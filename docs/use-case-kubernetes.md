# Kubernetes

Not a profile - a deployment, and a walkthrough you follow top to bottom.
Each release publishes a Helm chart beside the image, at
`oci://ghcr.io/hyperi-io/charts/culvert`. The chart version is the release
version, so chart `X.Y.Z` deploys image `vX.Y.Z`. Nothing is cloned to
install it. The `tests/k8s` tier installs these values on a live cluster, run by
hand rather than in CI.

The chart runs one replica by default, and the PKI volume makes its rollout Recreate. So an upgrade disconnects every client until the new pod is up. OpenVPN on external PKI can [run several pods](#8-several-pods), and so can [WireGuard](#9-wireguard-on-several-pods) with a shared key.

## 1. A namespace the pod is allowed in

The VPN data plane creates the tun device, programs routing and NAT, and sets
`net.ipv4.ip_forward`. That needs root, `NET_ADMIN` and the `/dev/net/tun` host
device, so a restricted-PodSecurity namespace rejects it. Give culvert a separate
namespace at the privileged level:

```bash
kubectl create namespace vpn
kubectl label namespace vpn pod-security.kubernetes.io/enforce=privileged
```

## 2. Install

The chart renders the pod from culvert's contract and nothing more. The tun
device, `ip_forward`, the config file and the opt-in listeners all come from
values. Write this as `values.yaml`:

<details>
<summary>values.yaml for the install</summary>

```yaml
# Mount `config` as the single file /etc/vpn/profiles/culvert.yaml, so the
# image's own profiles stay beside it. CULVERT_PROFILE makes culvert read it.
configMount:
  subPath: true

extraEnv:
  CULVERT_PROFILE: culvert
  CULVERT_SERVER_CN: vpn.example.com
  CULVERT_LOG_MODE: stdout
  # Kubernetes drops a stopping pod's UDP clients at once, so a drain only
  # delays telling them to reconnect.
  CULVERT_DRAIN_SECONDS: "0"

# /proc/sys is read-only inside a container, so ip_forward is set by a short
# privileged init container. It changes the pod's network namespace only.
initContainers:
  - name: enable-ip-forward
    image: '{{ include "scalo-service.image" . }}'
    command: [sysctl, -w, net.ipv4.ip_forward=1]
    securityContext:
      privileged: true
    resources:
      requests:
        cpu: 10m
        memory: 16Mi

# OpenVPN and WireGuard open /dev/net/tun.
extraVolumes:
  - name: tun
    hostPath:
      path: /dev/net/tun
      type: CharDevice
extraVolumeMounts:
  - name: tun
    mountPath: /dev/net/tun

# LoadBalancer Services for every port marked `public`.
publicService:
  enabled: true
  externalTrafficPolicy: Local

# Opt-in listeners. Keep the entries whose CULVERT_* switch you turn on.
extraPorts:
  - { name: openvpn-tcp, port: 1194, protocol: TCP, public: true }
  - { name: openvpn-https, port: 443, protocol: TCP, public: true }
  - { name: wg-https, port: 4443, protocol: TCP, public: true }
  - { name: oauth2-udp, port: 9000, protocol: TCP, public: true }
  - { name: oauth2-https, port: 9001, protocol: TCP, public: true }
  - { name: oauth2-tcp, port: 9002, protocol: TCP, public: true }
  - { name: client-download, port: 8443, protocol: TCP, public: true }
```

</details>

Then install the release you want. `helm show chart
oci://ghcr.io/hyperi-io/charts/culvert` prints the newest:

```bash
helm install culvert oci://ghcr.io/hyperi-io/charts/culvert \
  --version <release> -n vpn -f values.yaml
```

Four notes on the values:

- `config:` is written to `culvert.yaml`. Put anything you would put in a
  profile there. Without `CULVERT_PROFILE: culvert` the file is never read.
- `extraEnv` takes every `CULVERT_*` knob from [.env.example](../.env.example)
  that is not a secret. Secrets go in a Secret (see section 5).
- `image: '{{ include "scalo-service.image" . }}'` gives the init container the
  pod's image, so it never drifts from the release.
- Helm replaces a list rather than merging it. A second values file that sets
  `extraVolumes` or `extraVolumeMounts` has to repeat the tun entries.

On a kubelet started with `--allowed-unsafe-sysctls net.ipv4.ip_forward` you can
drop the init container and set `podSecurityContext.sysctls` instead.

### 3. The PKI volume

The chart renders a `culvert-pki` PersistentVolumeClaim (1Gi, ReadWriteOnce)
by default and mounts it at `/etc/vpn/pki`. It holds the CA, the CRL and the
WireGuard peer allocations. Lose it and every issued client config stops
working, because the next start mints a fresh CA.

The claim names no StorageClass, so it takes the cluster default. On a cluster
with no default StorageClass the claim stays `Pending` and the pod waits on it.
Name one, or bring a claim of yours:

```yaml
writablePaths:
  pki:
    persistence:
      storageClass: fast-ssd   # or: existingClaim: my-pki
      size: 1Gi
```

`persistence.enabled: false` swaps the claim for an `emptyDir`. With local PKI
every restart then mints a fresh CA, so keep that to a throwaway test. With
external PKI the pods can run that way, as in [section 8](#8-several-pods).

## 4. Expose and open listeners

The chart renders a ClusterIP Service for the pod: the metrics port `9090` and
every VPN port. `publicService.enabled` adds LoadBalancer Services for the
ports marked `public: true`:

- `culvert-public` has the TCP ports and `culvert-public-udp` the UDP ones,
  because many clouds refuse one Service that mixes the two.
- The metrics port is not public, so the LoadBalancer never publishes `/livez`,
  `/readyz` or `/metrics`.
- `externalTrafficPolicy: Local` keeps the client's original source address, which
  the connection log, `CULVERT_OAUTH2_CHECK_IPADDR` and the WireGuard shared-key
  warning need.

Pin the addresses clients dial with `publicService.loadBalancerIP` (TCP) and
`publicService.udpLoadBalancerIP` (UDP), and clamp who can reach them with
`publicService.loadBalancerSourceRanges`. Or leave `publicService` off and put
a Gateway API `UDPRoute` (or TLS passthrough for the HTTPS listeners) in front
of the ClusterIP Service.

OpenVPN over UDP is on by default and its port (`1194/UDP`) is always
published. Every other listener is two edits
that must agree: the `CULVERT_*` switch in `extraEnv`, and its `extraPorts`
entry so the port reaches the Service.

| Port name | Port | Switch | Notes |
|---|---|---|---|
| `openvpn-tcp` | 1194/TCP | `CULVERT_TCP_ENABLED=true` | TCP fallback |
| `openvpn-https` | 443/TCP | `CULVERT_HTTPS_ENABLED=true` | OpenVPN over HTTPS (stunnel) |
| `wg-https` | 4443/TCP | `CULVERT_WG_HTTPS_TUNNEL_ENABLED=true` | WireGuard over HTTPS (wstunnel) |
| `oauth2-udp` | 9000/TCP | `CULVERT_OAUTH2_ENABLED=true` | OIDC callback for the UDP listener |
| `oauth2-https` | 9001/TCP | `CULVERT_OAUTH2_ENABLED=true` | OIDC callback for the HTTPS listener |
| `oauth2-tcp` | 9002/TCP | `CULVERT_OAUTH2_ENABLED=true` | OIDC callback for the TCP listener |
| `client-download` | 8443/TCP | `CULVERT_CLIENT_DOWNLOAD_ENABLED=true` | `CULVERT_CLIENT_DOWNLOAD_BIND=0.0.0.0` and a token |

WireGuard is the exception. Set `config.protocol` to `wireguard` or `both` and
the chart opens `51820/UDP` itself, with no `extraPorts` entry.

## 5. OIDC and other secrets

The OIDC client secrets come from a Secret the chart reads by name,
`culvert-oauth2` unless `secrets.oauth2.existingSecret` says otherwise:

```bash
kubectl -n vpn create secret generic culvert-oauth2 \
  --from-literal=CULVERT_OAUTH2_CLIENT_SECRET=... \
  --from-literal=CULVERT_OAUTH2_HTTP_SECRET=...
```

Both keys are optional, so a server with OIDC off starts without the Secret.
The non-secret OIDC settings (`CULVERT_OAUTH2_ISSUER`, `CULVERT_OAUTH2_CLIENT_ID`
and the rest in [.env.example](../.env.example)) go in `extraEnv`. The callbacks
need a TLS pair as well, at `CULVERT_OAUTH2_TLS_CERT` and `CULVERT_OAUTH2_TLS_KEY`,
which are required when OIDC is on. Mount a Secret there with `extraVolumes`
and `extraVolumeMounts`.

Any other secret, such as the client-download token, comes in from a Secret as well:

```yaml
extraEnv:
  CULVERT_CLIENT_DOWNLOAD_TOKEN:
    valueFrom:
      secretKeyRef:
        name: culvert-download
        key: token
```

`extraEnvFrom` loads a whole Secret as environment when you would rather.

## 6. External PKI

Production clusters generally do not want a self-generated CA. Set
`CULVERT_PKI_MODE=external` and point at one of:

- File: certs mounted from a Kubernetes Secret (or cert-manager) volume.
  `CULVERT_SECRETS_*_PATH` are file paths. The values below do this.
- OpenBao: Kubernetes auth exchanges the pod ServiceAccount token for a
  short-lived token, with no static secret in env. The chart leaves the token
  unmounted by default, so set `serviceAccount.mountToken: true`, plus
  `CULVERT_SECRETS_OPENBAO_AUTH_METHOD=kubernetes` and
  `CULVERT_SECRETS_OPENBAO_ROLE`. `CULVERT_SECRETS_*_PATH` are secret paths,
  and each secret holds its content (PEM, key, CRL or peers file) in a field
  named `value`.
- AWS Secrets Manager: use IRSA on EKS, with no static AWS keys. The role goes
  on the ServiceAccount as `serviceAccount.annotations`
  (`eks.amazonaws.com/role-arn`).

For the file provider, create the Secret, then add this to `values.yaml`:

```bash
kubectl -n vpn create secret generic culvert-pki-external \
  --from-file=ca.crt --from-file=server.crt --from-file=server.key \
  --from-file=crl.pem --from-file=tc.key
```

```yaml
extraEnv:
  CULVERT_PKI_MODE: external
  CULVERT_SECRETS_PROVIDER: file
  CULVERT_SECRETS_CA_CERT_PATH: /etc/vpn/pki-external/ca.crt
  CULVERT_SECRETS_SERVER_CERT_PATH: /etc/vpn/pki-external/server.crt
  CULVERT_SECRETS_SERVER_KEY_PATH: /etc/vpn/pki-external/server.key
  CULVERT_SECRETS_CRL_PATH: /etc/vpn/pki-external/crl.pem
  CULVERT_SECRETS_TC_KEY_PATH: /etc/vpn/pki-external/tc.key

# These replace the lists from section 2, so they carry the tun entries too.
extraVolumes:
  - name: tun
    hostPath:
      path: /dev/net/tun
      type: CharDevice
  - name: pki-external
    secret:
      secretName: culvert-pki-external
      defaultMode: 0400
extraVolumeMounts:
  - name: tun
    mountPath: /dev/net/tun
  - name: pki-external
    mountPath: /etc/vpn/pki-external
    readOnly: true
```

`ca.crt`, `server.crt` and `server.key` are required. `crl.pem` and `tc.key` are
optional, so drop the path of one the Secret doesn't hold.

Without `tc.key` the server mints a tls-crypt-v2 key, and a client config works
against the server that issued it and no other.

With no CRL at start, OpenVPN checks none, so a revoked certificate still
connects. That lasts until you set `CULVERT_SECRETS_CRL_PATH` and restart,
because the choice is made when the server config is written. With the path set
and no file at it, OpenVPN won't start, unless the PKI volume holds an earlier
CRL. It then starts on that one and misses every later revocation.

The fetched files are checked as one set before any is written: the server
certificate must verify against `ca.crt` and be in date, `server.key` must be its
key, `crl.pem` must be signed by `ca.crt`, and `tc.key` must be a tls-crypt-v2
server key. If any check fails, nothing is written and the server starts on the
files in its PKI volume, or stops if it holds none.

Detail is in [External PKI in the README](../README.md#configuration) and the
External PKI section of [.env.example](../.env.example).

## 7. Observe

- Probes: liveness `/livez`, readiness `/readyz` and a startup probe on
  `/livez`, all on the metrics port (`9090`). They are served always,
  independent of the metrics toggle.
- Metrics: the pod has `prometheus.io/scrape`, `prometheus.io/port` and
  `prometheus.io/path` annotations. `/metrics` serves when
  `CULVERT_METRICS_ENABLED=true`. The annotations stay on with metrics off, so
  set `telemetry.prometheus.scrape: false` then.
- Stop: on SIGTERM readiness drops and OpenVPN stops, which tells its UDP
  clients to reconnect. Every child gets 15 seconds to exit, inside a 30 second
  termination grace period. A `CULVERT_DRAIN_SECONDS` above 0 holds that back,
  and a UDP client then waits out its 60 second ping timeout, because the
  message has no way back to it.

## 8. Several pods

Several pods can serve behind one address when they load one identity from the Secret in section 6. For OpenVPN it needs `ca.crt`, `server.crt`, `server.key` and `tc.key`, plus `crl.pem` to revoke a client. For WireGuard it needs two more, [in section 9](#9-wireguard-on-several-pods). Add this to `values.yaml`:

```yaml
# Each pod reads its PKI from the Secret, so none needs the volume.
writablePaths:
  pki:
    persistence:
      enabled: false

# Scales on CPU. Without KEDA, set `replicaCount: 2` instead.
keda:
  enabled: true
  minReplicaCount: 2
  maxReplicaCount: 6
```

A client stays on the pod it connected to. When that pod stops, the client reconnects through the Service to another one within a few seconds. With two pods or more the chart adds a disruption budget and starts a new pod before it stops an old one.

These need one pod, and the chart renders more without complaint:

- WireGuard without the shared key and peers file, because each pod mints its own server key.
- Local PKI. Each pod would mint a different CA.
- OIDC sign-in. The browser's reply has to reach the pod that holds the connection.

An OpenVPN pod's tunnel network is the same as every other pod's, so two clients on different pods can hold one tunnel address. Traffic from a client leaves with the pod's address, so replies still find it. Traffic to a client has to go through the pod that holds it.

To revoke an OpenVPN client, update `crl.pem` in the Secret. Kubernetes copies the change to each pod in about a minute, and each pod looks for it every `CULVERT_CRL_POLL_SECONDS` (60). A new revocation ends the revoked client's sessions and leaves the others connected. A server on your own templates needs their `learn-address` line for that, or every OpenVPN client on the pod reconnects.

## 9. WireGuard on several pods

Add the server key and the peers file to the Secret, as `wg.key` and `wg-peers.conf`, and name both under `extraEnv`. One without the other stops the pod at start:

```yaml
  CULVERT_SECRETS_WG_SERVER_KEY_PATH: /etc/vpn/pki-external/wg.key
  CULVERT_SECRETS_WG_PEERS_PATH: /etc/vpn/pki-external/wg-peers.conf
```

`wg.key` is one `wg genkey` private key, read at start, and a new one means writing every client's config again. The peers file holds one block a client, each on its own address in `CULVERT_WG_NETWORK` other than the first, which is the server's:

```ini
# zaphod
[Peer]
PublicKey = <the client's public key>
AllowedIPs = 10.8.3.2/32
```

Only comments, blank lines, `[Peer]`, `PublicKey` and `AllowedIPs` are allowed, and the comment above a block names the client in logs and metrics. Any other line, a bad key, a repeated key or address or an empty file refuses the whole file, so to revoke the last client leave a comment in it: a running pod keeps the last good list and logs an error, and a new pod with no earlier copy doesn't start.

To add a client, run `wg genkey` for it, add its block to the Secret and write its config. `generate-client` and `revoke-client` refuse WireGuard here:

```ini
[Interface]
PrivateKey = <the client's private key>
Address = 10.8.3.2/32

[Peer]
PublicKey = <wg pubkey < wg.key>
Endpoint = vpn.example.com:51820
AllowedIPs = 10.8.3.0/24
PersistentKeepalive = 25
```

Add your routed networks to `AllowedIPs`. Keep `PersistentKeepalive`, because only the client starts a handshake: each pod drops its own, over IPv4, so that a second pod can't take a client over.

To revoke a client, remove its block. Kubernetes copies the change to each pod in about a minute, each pod reads it every `CULVERT_CRL_POLL_SECONDS` (60), and the client's session ends at once. Other clients stay connected.

A lost pod costs each of its WireGuard clients that is sending traffic about 15 seconds, which is WireGuard's handshake timer. A client sending only keepalives finds out at its next rekey, so it can be unreachable for about 2 minutes. The other pods' clients notice nothing.

To move a one-pod install over, take `wg.key` from `/etc/vpn/pki/wireguard/server_private.key` and the peer blocks from `/etc/vpn/server/wg0.conf`, and issued client configs keep working.

Related pages:

- [use-case-edge-fleet.md](use-case-edge-fleet.md) - the hub-and-spoke fleet
  deployment that runs on this chart
- [use-case-corporate.md](use-case-corporate.md) - OIDC SSO and per-user
  certs, the config side of a corporate cluster deploy
- [Configuration and operation in the README](../README.md#configuration)
- [addressing.md](addressing.md) - tunnel subnet defaults and overrides
