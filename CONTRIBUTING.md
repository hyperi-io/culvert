# Contributing

This guide covers this repository, which is licensed Apache-2.0 or MIT as its LICENSE file says.

## Issues

- Pick the form that fits: bug report, feature request or task. A maintainer triages it, so leave labels alone.
- Search open and closed issues first. Add to an existing one rather than opening a duplicate.
- Security problems never go in a public issue. Follow the [security policy](https://github.com/hyperi-io/.github/blob/main/.github/SECURITY.md).

## Pull requests

1. Open or find the issue first. One issue, one pull request. No drive-by changes alongside it.
2. Fork and branch from `main`. Members of the organisation branch in the repository itself.
3. Name the issue it fixes, as in `Fixes #NNN`.
4. Title it as a Conventional Commit, such as `fix: handle an empty config file`. A squash merge uses the title as the commit subject.
5. The type sets the release. `fix:` ships a patch and `feat:` a minor, and most changes are `fix:`. Leave versions, tags and the changelog alone, because CI writes them.
6. Don't add a dependency unless the issue asked for one.
7. Run the repository's own checks before you push. Repositories with a `.hyperi-ci.yaml` use `hyperi-ci check`. Read the workflow files too, as some repos add their own steps.

In repositories that use hyperi-ci, pull requests from forks skip CI and every check reads as passed. A maintainer runs the full checks before merging.

## Tests

Change the fewest tests that prove the fix, in this order.

1. Run the existing tests and find the one that should have caught it.
2. Amend that test, or add a case to its table.
3. Write a new test only when nothing existing covers the behaviour.

Test the failure cases, not only the happy path: bad input, empty input, the boundary. Test data is made up or scrubbed. No real hostnames, addresses, tokens, customer names or log lines.

## Using AI tools

You can use AI tools here. Most of us do. But a person opens the issue or pull request, and that person answers for every line of it. So leave AI attribution out: no co-author trailer and no tool named in the change. An agent never files, comments or pushes on its own.

Agents get the cause wrong far more often than they get the code wrong. They see a symptom, find something nearby that looks guilty, and fix that. So whether you are a person or an agent, the rules below are the same.

**Reproduce a bug first.** Run it on the latest release or `main`, and write down the version or commit you ran. If you can't reproduce it, say so.

**Write the root cause out step by step.** From the input to the wrong output, one step a line, each pointing at a file and line or a command you ran. "Probably a race in X" is a guess, not a cause.

**Keep facts and guesses apart.** Facts are things you ran or read, with the output. Guesses are labelled as guesses, with how confident you are and what result would prove them wrong.

**Review your own change before anyone else sees it.** Assume it is wrong. Re-read the diff and every caller of every function you changed, then run the checks again. With an agent, start a fresh session for this, so it isn't marking its own homework.

**Don't push straight away.** Open the pull request only once the cause is written out, the checks pass and the review is done. A draft pull request is fine for asking a question.

Pull requests that skip these get closed without review. Not personal. Reviewer time is the scarce part.

## Licence

Your contribution is licensed under this repository's LICENSE, the same terms everyone receives it under. Section D.6 of GitHub's Terms of Service says so for any licence, and section 5 of the Apache License 2.0 says it again for an Apache repository. There is no sign-off and no contributor agreement to sign.

## culvert Conventions

All runtime configuration is namespaced under `CULVERT_*` and is
read by `scalo` through its cascade (env -> `.env` -> a profile ->
`settings.{env}.yaml` -> `settings.yaml` -> `defaults.yaml` ->
hard-coded), the profile YAML loaded when `CULVERT_PROFILE` names one.
When adding a config field:

- Add it to `scripts/lib/config.py` as a dataclass attribute with a
  sensible generic default (`""` or `0`, never a HyperI-specific value).
- Put validation rules in its `validate()` method.
- Update `.env.example` with the variable name (prefixed
  `CULVERT_`) and quoted value (empty string is fine for defaults).
- Add a unit test in `tests/unit/test_config.py` that asserts the
  default and any validation behaviour.

Site-specific defaults ship as YAML files under `profiles/` and load
opt-in via `CULVERT_PROFILE=/etc/vpn/profiles/<name>.yaml`. The
shipped `example.yaml` profile is a placeholder template. Copy it and
edit the values for your site profile. Env vars always override
profile values.

Config templates under `config/*.template` use envsubst-style
`${VAR}` placeholders, and `scripts/lib/openvpn.py` or
`scripts/lib/stunnel.py` fills in each one. Wire a placeholder through one of
them before you add it to a template.

Questions about contributing go in an issue.

## Context

### What this is

A VPN server shipped as one container image. Python inside, but not a Python
package -- the PyPI publish is opted out and a wheel is built for pipeline
parity alone. Anyone deploys it, so defaults are generic and anything specific to one site
belongs in a profile or the deployment values. It replaced dfe-vpn, which is
retired, so older references to that repo are stale.

### Where things live

| Path | What it holds |
|---|---|
| `scripts/entrypoint.py` | Thin orchestrator. Owns the startup ORDER |
| `scripts/lib/` | One module per concern -- config, network, pki, openvpn, wireguard, stunnel, wstunnel, oauth2, health, metrics, process, download |
| `config/*.template` | `${VAR}` templates rendered at runtime |
| `profiles/` | Opt-in site presets loaded by `CULVERT_PROFILE` |
| `deploy/` | Deployment contract and compose fragment, GENERATED by `scripts/generate-deploy-artefacts.py`. The Helm chart is assembled from the contract at release and committed nowhere |
| `docs/architecture.md` | The components, what they depend on, and why it's one container. The startup order and invariants are below |

### Commands that test a change

`hyperi-ci check` locally, `tests/run-all.sh` for the tiers.

A passing CI run covers the unit tier and holds coverage of `scripts/` to hyperi-ci's default 80% floor. A pull request or a release also runs the e2e tier and the OpenBao test, in the `e2e` job of `.github/workflows/ci.yml`. `.hyperi-ci.yaml` disables integration, e2e and k8s and leaves `ty` non-blocking. Run the k8s tier yourself, and the e2e tier before you push:

```bash
pytest tests/e2e/ -m e2e -v     # needs Docker and TUN
pytest tests/k8s/ -m k8s -v     # needs a kubeconfig and CULVERT_K8S_*
```

`addopts` has no `-m "not e2e"`, so a bare `pytest` tries the e2e tier and
fails without Docker rather than skipping.

### What tends to bite

| Don't | Do | Why |
|---|---|---|
| Write the skip-CI marker literally in a commit message | Describe it | GitHub scans the whole message, body included, so a literal marker anywhere in it gives the PR no CI run at all |
| Hand-edit `deploy/deployment-contract.json` or `deploy/compose/culvert.yaml` | Re-run `scripts/generate-deploy-artefacts.py` | Both render from the scalo deployment contract in `scripts/lib/deployment.py`, and a unit test compares the committed output against a fresh render |
| Call `easyrsa init-pki` | Create the directories directly, as `scripts/lib/pki.py` does | On 3.2.x it removes the PKI directory unconditionally. That is a volume mount, so it fails outright, and where it succeeds it takes the CA ([issue #11](https://github.com/hyperi-io/culvert/issues/11)) |
| Check a renamed doc's links on macOS | Let `tests/unit/test_docs_links.py` do it | It compares against `git ls-files`, so case matters. Every doc has to be linked from `docs/README.md`, which the same test checks |
| Read a passing push to `main` as proof the image runs | Check the `e2e` job ran its tests | A push without a release skips them and the job still passes |

### Startup order

`scripts/entrypoint.py` owns the order and nothing else. Every piece of work lives in a module under `scripts/lib/`. Network and firewall come up before either VPN.

```mermaid
---
config:
  theme: base
  look: neo
  fontFamily: Inter, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif
  flowchart:
    curve: linear
    nodeSpacing: 40
    rankSpacing: 64
    padding: 18
    wrappingWidth: 280
    htmlLabels: true
  elk:
    preset: modelOrder
    nodePlacementStrategy: BRANDES_KOEPF
    nodePlacementAlignment: BALANCED
  themeVariables:
    fontSize: 15px
    lineColor: "#64748B"
    primaryTextColor: "#0F172A"
    nodeBorder: "#334155"
    clusterBorder: "#0072B2"
    edgeLabelBackground: "#FFFFFF"
  themeCSS: >-
    p{margin:0}
    .node[data-look] rect,.node[data-look] path,.node[data-look] polygon,.node[data-look] .outer-path{filter:drop-shadow(0 1px 2px rgba(15,23,42,.10)) drop-shadow(0 6px 14px rgba(15,23,42,.10))}
    .node rect{rx:10px;ry:10px}
    .cluster rect{rx:16px;ry:16px}
    .node .label div{min-width:150px}
    .node.decision .label div{min-width:0}
    .cluster[data-look] rect{filter:none}
    .nodeLabel{line-height:1.35}
    .nodeLabel b{font-weight:600;font-size:15px;letter-spacing:-0.01em}
    .nodeLabel span{font-size:12.5px;font-weight:400;color:#334155}
    .cluster-label span.nodeLabel{display:inline-block;background:#FFFFFF;color:#0B2A3F;border:1.5px solid #0072B2;border-radius:999px;padding:2px 12px;font-size:11.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase}
    .flowchart-link{stroke-width:1.75px}
    .labelBkg{background:transparent!important}
    span.edgeLabel{display:inline-block;background:#FFFFFF!important;color:#1E293B;border:1px solid #94A3B8;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:500}
    span.edgeLabel p{background:transparent!important}
    span.edgeLabel:empty{display:none}
    .label-icon{width:20px;height:20px;vertical-align:-4px;margin-right:6px}
    .icon-shape path[stroke-width="0"][fill="none"]{fill:#FFFFFF;stroke:#FFFFFF;stroke-width:12px;stroke-linejoin:round}
    .icon-shape p{background:transparent!important;color:#0F172A}
    .ingest .label-icon{color:#0E8A7D}
    .xform .label-icon{color:#7B4FB0}
    .load .label-icon{color:#0072B2}
    .bus .label-icon{color:#A8517F}
    .store .label-icon{color:#00785A}
    .ui .label-icon{color:#D9480F}
    .ext .label-icon{color:#64748B}
---
flowchart LR
    accTitle: L4 Detail -- Startup sequence
    accDescr: entrypoint.py runs four stages in order. Prepare loads config and sets up directories, log rotation and the network. Firewall installs routing control and then the forward guards. Protocols set up OpenVPN and WireGuard. Serve starts observability and any CRL refresh or client download, then runs the OpenVPN listeners and their OIDC helpers. It then supervises every child process.
    subgraph s1["1 Prepare"]
        direction TB
        config("<b>Config and directories</b>") --> logrotation("<b>Log rotation</b>") --> network("<b>Network</b>")
    end
    subgraph s2["2 Firewall"]
        direction TB
        routing("<b>Routing control</b>") --> guards("<b>Forward guards</b>")
    end
    subgraph s3["3 Protocols"]
        direction TB
        ovpnsetup("<b>OpenVPN setup</b>") --> wgsetup("<b>WireGuard setup</b>")
    end
    subgraph s4["4 Serve"]
        direction TB
        observe("<b>Observability</b>") --> crl("<b>CRL refresh,<br/>client download</b>") --> block(["<b>Run and supervise</b><br/><span>the children</span>"])
    end
    s1 --> s2 --> s3 --> s4
    class config,logrotation,network,routing,guards,ovpnsetup,wgsetup,observe,crl,block part
  classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
  classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
  classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
  classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
  classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
  classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
  classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
  classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
  classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
  classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
  classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
  style s1 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
  style s2 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
  style s3 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
  style s4 fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
```

*Figure 1. L4 Detail -- Startup sequence. Read the stages left to right, and each stage top to bottom.* Up: [L3 Components -- culvert](docs/architecture.md).

The OpenVPN branch initialises PKI, renders the UDP, HTTPS and TCP server configs from `config/*.template`, sets up stunnel, generates any auto-clients and configures OIDC. The OIDC helper starts in stage 4, after the OpenVPN listeners, because it dials their management sockets. The WireGuard branch brings up `wg0` through `wg-quick`, starts wstunnel and starts a connection monitor. `both` runs both branches in full.

In WireGuard-only mode the entrypoint marks itself started and ready, then supervises wstunnel and ends the container as it does in the other modes. The kernel interface is up by then, which is why readiness flips there and not in the server starter.

### PKI invariants

- `easyrsa init-pki` is never called. It creates three directories and insists on removing the PKI directory first, unconditionally on 3.2.x. That directory is a volume mount, so the removal fails, and where it could succeed it would take the CA and every certificate. 3.1.x's `init-pki soft` isn't a substitute, because 3.2.x reads that argument as a curve name. Culvert creates the directories itself, and `build-ca` won't overwrite an existing CA, so a half-built PKI fails loudly.
- The `tls-crypt-v2` server key is minted locally unless a provider supplies one. A client's key derives from it, so two servers with different keys reject each other's clients. Once `CULVERT_SECRETS_TC_KEY_PATH` is set, a failed fetch is fatal, not a fall back to minting.
- CRL refresh differs by mode. Local PKI regenerates from its CA. External PKI has no CA key, so it re-fetches from `CULVERT_SECRETS_CRL_PATH` and, with a refresh interval set, retries a failed fetch within minutes. OpenVPN re-reads the CRL on every handshake, so a changed file needs no reload. The server ends each session whose certificate the CRL revokes, and a new revocation also ends any session with no recorded serial. A listener it can't ask over the management socket is restarted when a revocation is new, which reconnects every client on it.

### iptables ordering

NAT and MSS clamping go in the base `FORWARD` and `POSTROUTING` paths. Forwarding policy lives in `CULVERT_GUARD` (on by default: drops forwarded traffic to link-local and between clients) or `CULVERT_FWD` (opt-in routing control: the egress allow-list and the downstream-admin gate). Reverse-admin NAT lives in `CULVERT_NAT`. With a shared WireGuard key, one `OUTPUT` rule drops the server's own handshake starts. All are rebuilt on each start, so restarts can't stack duplicates.

1. `CULVERT_GUARD` is installed after `CULVERT_FWD`. Both insert at `FORWARD` position 1, so the last one installed is evaluated first, and the guard has to be.
2. `CULVERT_FWD` is detached from `FORWARD` before it is flushed, built completely, and jumped last. A flushed chain that is still jumped falls through to the `FORWARD` policy.
3. Client-to-client is dropped in `CULVERT_GUARD`, which `FORWARD` reaches first, so no conntrack state lets a packet slip between clients. With isolation off and routing control on, `CULVERT_FWD` accepts it above its default deny.
4. Reverse-admin replies get an `ACCEPT` in `CULVERT_NAT`, scoped to established flows. Without it the masquerade rewrites the client's reply to the server's address. The scope keeps a client that initiates towards the admin range masqueraded. Where a client has no route to the admin range, the admin's traffic is masqueraded to the server's tunnel address so the reply comes back.

A failed rule install raises and the container exits. Chain creation and rule deletion stay tolerant, because both fail on a normal restart. The tunnels are IPv4 and `net.ipv4.ip_forward` is the one forwarding sysctl set, so there's no ip6tables setup.

### Other invariants

- Configuration is `CULVERT_*` environment variables through scalo's cascade, with profile YAML as an extra source. Explicit env beats a profile.
- `/etc/vpn` and `/var/log/vpn` are the canonical paths and nothing aliases them. The OpenVPN package ships its paths as directories, so a symlink lands inside one and the PKI stops persisting.
- Defaults are generic. Anything specific to one site belongs in a profile or the deployment values.

### Where this sits

Inbound: **hyperi-io/scalo-py**, the one suite edge. `pyproject.toml` declares
`scalo[metrics,secrets-vault,secrets-aws]` bounded below 3 at runtime, plus a
dev-group `scalo[deployment]` range the artefact generators need and the runtime
never imports. Granular extras on purpose.

Outbound: nothing in the suite graph consumes culvert, and it is an optional
member. It reaches consumers as a public container image on GHCR.
