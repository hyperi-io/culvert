# Supply Chain

Where every third-party piece of the image comes from, what the build checks, and what it doesn't. The `Dockerfile` pins them all except the apt packages, where OpenVPN has a minimum version:

| Dependency | Source | Pinned version |
|---|---|---|
| Base image | `ubuntu` | tag and `sha256` digest in `BASE_IMAGE` |
| `openvpn-auth-oauth2` | [release `.deb`][oauth2] | `OPENVPN_AUTH_OAUTH2_VERSION`, `sha256` per arch |
| `wstunnel` | [release tarball][wstunnel] | `WSTUNNEL_VERSION`, `sha256` per arch |
| `openvpn` (server) | [official APT repo][openvpn] | stable channel, at least `OPENVPN_MIN_VERSION` |
| `easy-rsa`, `openssl`, `stunnel4` and other apt tools | Ubuntu archive | not pinned |
| `uv` | `ghcr.io/astral-sh/uv` image | tag and `sha256` digest in `COPY --from` |
| CPython 3.15 | [python-build-standalone][pbs] | the latest 3.15 patch the pinned `uv` lists |
| Python packages, `scalo` included | PyPI | hashes in `requirements-docker.txt` |

An unpinned apt tool is whatever the archive serves for the base image's release at build time, `iptables` and `wireguard-tools` included. `uv python install` fetches CPython and checks it against the `sha256` that `uv` carries for it. `requirements-docker.txt` holds exact versions and is an export of `uv.lock`.

[oauth2]: https://github.com/jkroepke/openvpn-auth-oauth2
[wstunnel]: https://github.com/erebe/wstunnel
[openvpn]: https://build.openvpn.net
[pbs]: https://github.com/astral-sh/python-build-standalone

External dependencies track the latest stable release that is at least 7 days old: the `minimumReleaseAge` cooldown in the org Renovate preset, a buffer against fresh-release regressions and the supply-chain attack window. A Renovate security update skips the wait. HyperI's packages (`scalo`, `grippo`) are exempt from the cooldown and track latest. `openvpn-auth-oauth2` and `wstunnel` move through `dependency-check.yml`, which proposes a release and both checksums as a PR once the release has waited 7 days. Take a security fix for either sooner by changing the version and checksums by hand.

Published images are multi-arch manifests for `linux/amd64` and `linux/arm64`, set in `.hyperi-ci.yaml`. No private registries or mirrors are used for the public image. In an air-gapped environment, fork and add a registry mirror.

## What is verified at build time

The build fails closed when any of these doesn't hold:

- The base image resolves through its `sha256` digest, so the tag beside it can't move what is pulled.
- `openvpn-auth-oauth2` and `wstunnel` are fetched over HTTPS from the upstream GitHub release and checked against a `sha256` pinned per architecture in the `Dockerfile`.
- The OpenVPN APT repository key must be EXACTLY one primary key, with the pinned fingerprint. Requiring a single `pub` record rather than grepping for ours means a compromised endpoint serving the pinned key alongside an attacker's key is rejected.
- The installed OpenVPN version is checked against `ARG OPENVPN_MIN_VERSION` with `dpkg --compare-versions`. The server config depends on 2.7 behaviour, so an older package aborts the build.
- Python dependencies install from `requirements-docker.txt` with `--require-hashes`, so a package that differs from its recorded hash fails the build.

What is NOT verified: the image is unsigned. Each platform has BuildKit's SLSA provenance attestation and no SBOM, and nothing signs either, so the provenance tells you how the image says it was built rather than proving it. If you need signed provenance, build the image yourself from a tagged commit and sign it.

Read the provenance and the labels of a release:

```bash
docker buildx imagetools inspect ghcr.io/hyperi-io/culvert:vX.Y.Z --format '{{json .Provenance}}'
docker buildx imagetools inspect ghcr.io/hyperi-io/culvert:vX.Y.Z \
  --format '{{json (index .Image "linux/amd64").Config.Labels}}'
```

To update a dependency, bump a version ARG and its checksums in the `Dockerfile`, and commit with a conventional-commit prefix (`fix:` for patch, `feat:` for minor). A security fix is `fix(security):`. Merging to `main` validates the change but doesn't ship it: publishing needs a `Release: true` trailer on the head commit, or a manual `workflow_dispatch` with `from-head=true`. The trigger table is in [CI/CD environment](ci-environment.md).
