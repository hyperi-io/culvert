# CI/CD Environment Configuration

The secrets and variables the culvert pipeline reads, the triggers that run it, and the tags it publishes.

## Build configuration

`.hyperi-ci.yaml` holds it. The image is `ghcr.io/hyperi-io/culvert`, built from `Dockerfile` for `linux/amd64` and `linux/arm64` on a release, and for amd64 alone on a pull request.

## Secrets and variables

Both workflows read these from the organisation or the repository:

| Name | Kind | Used for |
|---|---|---|
| `GH_APP_PRIVATE_KEY` | Secret | release tags and the dependency PR |
| `GH_APP_CLIENT_ID` | Variable | minting the GitHub App token |
| `HYPERCI_RUNNERS` | Variable | the runners for both workflows |

- `GH_APP_PRIVATE_KEY` is optional for a release. Without it the release tags as `github-actions`, can't bypass required checks and its push triggers no workflows. `dependency-check.yml` needs it to open its PR.
- The token is minted from the client ID, not the numeric App ID.
- `HYPERCI_RUNNERS` is JSON naming runners by repository visibility, and both workflows need it. The `e2e` job in `ci.yml` always runs on `ubuntu-24.04`.

`GITHUB_TOKEN` is provided by GitHub Actions and logs in to GHCR during publish.

## Local development

```bash
# Build development image
docker build -t culvert:dev .

# Run unit tests locally
uv run pytest tests/unit/ -q
```

## Workflow triggers

There are two workflows: `ci.yml` (the main pipeline, delegating to the shared hyperi-ci reusable workflow) and `dependency-check.yml` (weekly upstream-version checks). Publishing is gated, as the push-to-main rows show.

| Trigger | Action |
|---|---|
| Pull request to main | e2e, then lint, test and amd64 image build, no push |
| Push to main, no `Release: true` trailer | Validate-only: no e2e, no tag, no publish |
| Push to main with a `Release: true` trailer | e2e, then semantic-release, multi-arch build, push to GHCR |
| `workflow_dispatch` (`from-head=true`) | Same publish path, triggered by hand |
| Dependency Check (weekly, Mon 09:00 UTC) | PR when a pinned binary is behind |

A pinned binary is `openvpn-auth-oauth2` or `wstunnel`, and a release counts once it has waited 7 days.

The `e2e` job runs as two legs side by side. One runs the revocation and routing control tests, then the OpenBao PKI fetch. The other runs the kernel firewall and WireGuard, image PKI, shared PKI, WireGuard fleet, control-channel suite, server start, HTTPS tunnel, WireGuard connectivity and OIDC sign-in tests.

A release pushes the image as `vX.Y.Z`, `latest` and `sha-<first 8 hex of the commit>`, and the Helm chart as `oci://ghcr.io/hyperi-io/charts/culvert` at `X.Y.Z`. [supply-chain.md](supply-chain.md) lists where each third-party binary comes from.
