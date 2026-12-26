# Culvert Test Suite

The test tiers, their tooling and their cleanup, laid out like this:

```text
tests/
|-- unit/           # Python unit tests (pytest)
|-- integration/    # OpenBao fetch against a real server (pytest)
|-- e2e/            # Full VPN connectivity over docker-compose (pytest)
|-- k8s/            # Published Helm chart on a live cluster (pytest, opt-in)
|-- cleanup.py      # Remove infrastructure an interrupted run left behind
|-- doc_values.py   # Read the Helm values the Kubernetes walkthrough documents
|-- tidy.py         # Session-end cleanup registry used by e2e and k8s
`-- conftest.py     # pytest fixtures (temp_dir, clean_env, mock_pki_dir)
```

## Unit Tests (`tests/unit/`)

Fast, isolated tests for Python modules. Run locally without Docker.

- Framework: pytest
- Purpose: Test config parsing, validation, template generation, metrics parsing
- Dependencies: `uv sync --dev`

```bash
# Run all unit tests
python3 -m pytest tests/unit/ -v

# Run a specific test file
python3 -m pytest tests/unit/test_config.py -v

# Run with coverage
python3 -m pytest tests/unit/ --cov=scripts/lib --cov-report=term
```

Each file in `tests/unit/` names what it tests in its header.

## OpenBao Test (`tests/integration/`)

`test_openbao_pki.py` fetches a PKI from a real OpenBao. It writes to that server, so it reads `CULVERT_TEST_OPENBAO_ADDR` and `_TOKEN` and skips without them. CI runs it against the throwaway server in `docker-compose.openbao.yml`:

```bash
docker compose -f tests/integration/docker-compose.openbao.yml up -d --wait
env CULVERT_TEST_OPENBAO_ADDR=http://127.0.0.1:8200 CULVERT_TEST_OPENBAO_TOKEN=culvert-test pytest tests/integration/ -v
docker compose -f tests/integration/docker-compose.openbao.yml down -v
```

## E2E Tests (`tests/e2e/`)

Test full VPN connectivity against a self-contained docker-compose stack
(server + client + target containers brought up by `conftest.py`).
`test_wireguard_fleet.py` brings up its own two WireGuard servers on one key and one peers file. `test_shared_pki.py` runs two servers on one PKI volume. `test_revocation.py` also runs two on one external identity with no shared volume.

`test_kernel_firewall.py` and `test_kernel_wireguard.py` call the shipped functions inside culvert's own image and read the result back with `iptables-save`, `wg show` and `ip link show`. They test the firewall rules `scripts/lib/network.py` installs and the live `wg` sync. They need Docker and the `wireguard` kernel module on the Docker host.

- Framework: pytest + docker-compose
- Purpose: Validate VPN connections (OpenVPN UDP/TCP/HTTPS,
  WireGuard, WireGuard over HTTPS via wstunnel) from client to target
- Dependencies: Docker

```bash
# Run e2e tests (brings up the compose stack automatically)
pytest tests/e2e/ -m e2e -v
```

## Cluster Tests (`tests/k8s/`)

Install the published Helm chart on a live cluster, with the values
`docs/use-case-kubernetes.md` documents, and assert on what the cluster does
with it - capabilities, ip_forward in the pod netns, probes, SIGTERM drain,
external PKI, and client tunnels carrying traffic.

- Framework: pytest + kubectl + helm
- Dependencies: a cluster you can install into, and an image reference it
  can pull

Every site-specific value comes from `tests/k8s/.env` (gitignored). Copy
`tests/k8s/.env.example` and fill it in. Unconfigured, every test SKIPS with a
message naming what is missing, so they never fail a plain `pytest` run. They
never run in CI, because the `k8s` tier is disabled in `.hyperi-ci.yaml`.

```bash
pytest tests/k8s/ -m k8s -v
```

## Test Infrastructure Naming and Cleanup

Everything the docker and cluster tiers create takes the name of the tier that
created it, so you can tell at a glance what a stray object belongs to:

| Tier | Names |
|------|-------|
| docker e2e connectivity | `culvert-test-e2e-server`, `-client`, `-client-b`, `-target`, `-apparmor` |
| docker e2e kernel | `culvert-test-e2e-kernel-net`, `-noadmin`, `-peer-a`, `-peer-b` |
| docker e2e WireGuard fleet | `culvert-test-e2e-wg-fleet-admin`, `-server-a`, `-server-b`, `-client-a`, `-client-b` |
| docker e2e revocation | `culvert-test-e2e-revocation-*` |
| docker e2e routing control | `culvert-test-e2e-routing-server`, `-receiver`, `-client-a`, `-client-b`, `-admin`, `-admin-unrouted`, `-nonadmin` |
| docker e2e OIDC sign-in | `culvert-test-e2e-oidc-server`, `-dex`, `-client` |
| docker e2e shared PKI | `culvert-test-e2e-shared-pki-first`, `-second` |
| docker e2e live revocation | `culvert-test-e2e-live-*` |
| docker OpenBao fetch | `culvert-test-openbao` |
| cluster | `culvert-test-k8s-client`, `culvert-test-k8s-target`, release `culvert-test` |

The e2e and cluster tiers sweep their leftovers BEFORE they build, so a run that was killed
cannot make the next one fail on a name collision or a stale volume. They
tear down at session end however the session ends - a normal finish, a
collection error, Ctrl-C, or SIGTERM - because the cleanups are registered with
`tidy.py` rather than left to a fixture finaliser, which is skipped when the
process is signalled. `SIGKILL` cannot be trapped by anything, so for that case
the pre-run sweep is the guarantee. You start and stop the OpenBao container yourself.

To tidy up immediately rather than waiting for the next run:

```bash
python3 tests/cleanup.py                 # every tier
python3 tests/cleanup.py docker          # compose stacks only
python3 tests/cleanup.py k8s             # cluster objects only
```

The cluster sweep removes releases installed from the culvert chart in the
configured test namespace plus the pods this tier creates. It deliberately does
not delete the namespace: a namespace still Terminating when the next run starts
makes every pod creation fail, which reads as a cluster fault rather than as
leftover state.

`tests/run-all.sh` runs the unit and e2e tiers, and the integration tier when `CULVERT_TEST_OPENBAO_ADDR` is set. It skips a tier it can't run, and its summary names each one.

```bash
# Unit tests only (fast, no Docker)
python3 -m pytest tests/unit/ -v

# Every tier this host can run
./tests/run-all.sh
```
