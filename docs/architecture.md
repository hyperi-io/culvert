# culvert architecture

Culvert is a VPN server in one container: OpenVPN and WireGuard, configured by environment variable, with every capability past plain OpenVPN over UDP an explicit opt-in. In DFE it's the optional edge VPN that appliances dial into, and it stands alone anywhere else.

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
flowchart TB
    accTitle: L3 Components -- culvert
    accDescr: VPN clients reach OpenVPN or WireGuard, directly or through stunnel and wstunnel. The servers route client traffic to the site networks. OpenVPN can hand sign-in to openvpn-auth-oauth2 and an OIDC provider, an external PKI can supply certificates, and one listener serves health and metrics to a collector.
    clients("<b>VPN clients</b>")
    subgraph servers["Culvert"]
        direction LR
        openvpn("<b>OpenVPN</b><br/><span>UDP and TCP 1194</span>")
        oauth2("<b>openvpn-auth-oauth2</b><br/><span>OIDC sign-in, opt-in</span>")
        wireguard("<b>WireGuard wg0</b><br/><span>UDP 51820</span>")
        observability("<b>Health and metrics</b><br/><span>one listener, 9090</span>")
        stunnel("<b>stunnel</b><br/><span>TLS 443, opt-in</span>")
        wstunnel("<b>wstunnel</b><br/><span>TLS 4443, opt-in</span>")
        stunnel -.-> openvpn
        wstunnel -.-> wireguard
        openvpn -.-> oauth2
        wireguard ~~~ observability
    end
    networks("<b>Site networks</b>")
    external("<b>Opt-in services</b><br/><span>PKI, OIDC provider, collector</span>")
    clients -->|tunnels| servers
    servers -->|routed traffic| networks
    servers -.->|certificates,<br/>sign-in, metrics| external
    class clients,networks,external ext
    class openvpn,oauth2,wireguard,observability,stunnel,wstunnel part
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
  style servers fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
```

*Figure 1. L3 Components -- culvert.* Up: top of culvert. Down: [L4 Detail -- Edge fleet traffic](use-case-edge-fleet.md#reverse-admin-and-cgnat-addressing), [L4 Detail -- HTTPS-only access](#https-only-access).

## How data flows

1. A client on an open network dials OpenVPN or WireGuard. Behind HTTPS-only egress it dials stunnel or wstunnel on a TLS port, and they unwrap the session inside the container.
2. With OIDC on, OpenVPN hands each sign-in to openvpn-auth-oauth2, which sends the user to your OIDC provider before the tunnel opens.
3. The server routes client traffic to the site networks. Two iptables chains decide what a client may reach on the way.
4. Certificates come from local disk. In external mode a provider refreshes that disk, and culvert keeps serving on the cached files when the provider is down.
5. One listener serves `/livez`, `/readyz` and, when metrics are on, `/metrics`. OTLP is a push, so it adds no listener.

### HTTPS-only access

Each wrapper terminates TLS inside the container and forwards to its own server on localhost only.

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
    accTitle: L4 Detail -- HTTPS-only access
    accDescr: A client behind HTTPS-only egress reaches OpenVPN through stunnel and WireGuard through wstunnel. Both wrappers are optional.
    clients("<b>VPN clients</b>")
    subgraph tls["Optional TLS front"]
        direction TB
        stunnel("<b>stunnel</b><br/><span>TLS in front of OpenVPN</span>")
        wstunnel("<b>wstunnel</b><br/><span>TLS in front of WireGuard</span>")
    end
    openvpn("<b>OpenVPN</b><br/><span>own listener, localhost 1195</span>")
    wireguard("<b>WireGuard wg0</b><br/><span>UDP 51820</span>")
    clients -.->|HTTPS-only egress| tls
    stunnel -.-> openvpn
    wstunnel -.-> wireguard
    class clients ext
    class stunnel,wstunnel,openvpn,wireguard part
    %% merrow:begin
    classDef ingest fill:#FFFFFF,stroke:#0E8A7D,stroke-width:3px,color:#0F172A
    classDef xform fill:#FFFFFF,stroke:#7B4FB0,stroke-width:3px,color:#0F172A
    classDef load fill:#FFFFFF,stroke:#0072B2,stroke-width:3px,color:#0F172A
    classDef bus fill:#FFFFFF,stroke:#A8517F,stroke-width:3px,color:#0F172A
    classDef store fill:#FFFFFF,stroke:#00785A,stroke-width:3px,color:#0F172A
    classDef ui fill:#FFFFFF,stroke:#D9480F,stroke-width:3px,color:#0F172A
    classDef ext fill:#F4F6F8,stroke:#94A3B8,stroke-width:1.5px,stroke-dasharray:5 4,color:#0F172A
    classDef decision fill:#FFFFFF,stroke:#9A6700,stroke-width:3px,color:#0F172A
    classDef error fill:#FFFFFF,stroke:#C2410C,stroke-width:3px,color:#0F172A
    classDef control fill:#FFFFFF,stroke:#334155,stroke-width:3px,color:#0F172A
    classDef part fill:#FFFFFF,stroke:#94A3B8,stroke-width:1.5px,color:#0F172A
    style tls fill:none,stroke:#0072B2,stroke-width:1.5px,stroke-dasharray:6 4
    %% merrow:end
```

*Figure 2. L4 Detail -- HTTPS-only access.* Up: [L3 Components -- culvert](architecture.md).

## Components

Each part, its port and what starts it. OpenVPN listens on UDP while `CULVERT_UDP_ENABLED` is true (the default) and on TCP once `CULVERT_TCP_ENABLED=true`. openvpn-auth-oauth2 runs once for each enabled OpenVPN listener whose `CULVERT_OAUTH2_*_ENABLED` is true, and each of those defaults to `CULVERT_OAUTH2_ENABLED`.

| Part | Port | Runs when | Its page |
|---|---|---|---|
| OpenVPN | `1194/udp`, `1194/tcp` | `CULVERT_PROTOCOL` is `openvpn` (default) or `both` | [Client setup](vpn-client-setup.md) |
| stunnel | `443/tcp` | OpenVPN runs and `CULVERT_HTTPS_ENABLED=true` | [Travel](use-case-travel.md) |
| openvpn-auth-oauth2 | `9000-9002/tcp` | OIDC is on for an OpenVPN listener | [Corporate](use-case-corporate.md) |
| WireGuard wg0 | `51820/udp` | `CULVERT_PROTOCOL` is `wireguard` or `both` | [Client setup](vpn-client-setup.md) |
| wstunnel | `4443/tcp` | WireGuard runs, `CULVERT_WG_HTTPS_TUNNEL_ENABLED=true` | [Travel](use-case-travel.md) |
| Health and metrics | `9090/tcp` | always (`/metrics` with `CULVERT_METRICS_ENABLED=true`) | [Kubernetes](use-case-kubernetes.md) |

## External dependencies

What culvert needs from outside the image. External PKI goes through scalo secrets. OTLP push needs `CULVERT_OTEL_ENABLED` and `CULVERT_OTEL_ENDPOINT`. The `ovpn` module is in Linux from 6.16, and ovpn-backports builds it on older kernels.

| Dependency | Needed | Choices |
|---|---|---|
| A TUN device and `NET_ADMIN` | always | the host's |
| Site networks | always | whatever the routes and `CULVERT_*` routing settings name |
| PKI | always | local Easy-RSA, or a file mount, OpenBao or AWS |
| OIDC provider | with `CULVERT_OAUTH2_ENABLED` | any OIDC provider |
| Metrics collector | with metrics on | Prometheus scrape, or OTLP push |
| `ovpn` kernel module | for DCO, optional | the host's ([performance](performance.md)) |

The image keeps `wg` and `wg-quick` in `/usr/local/bin`, because a host's AppArmor profiles for the `/usr/bin` paths would deny them `/etc/vpn` in a container with no profile of its own.

## Deployment variants

- `docker run` with a TUN device is the five-minute start in the [README](../README.md).
- A `CULVERT_PROFILE` preset sets a site up in one go: `home`, `corporate`, `travel`, `edge-fleet` or `mobile`. Explicit env always beats a profile.
- The Helm chart runs one replica by default, with a ReadWriteOnce PKI volume. On external PKI OpenVPN can run several, and so can WireGuard with its server key and peers file from the secrets provider ([Kubernetes](use-case-kubernetes.md#8-several-pods)).
- Several OpenVPN instances can share one PKI volume under the compose overlay, with limits ([shared storage](shared-storage.md)).
- Run one culvert in each network namespace. Every start rebuilds the firewall chains, so two in one namespace would overwrite each other's rules.

## Design considerations

**Security.** `CULVERT_GUARD` drops forwarded client traffic to link-local, which on a cloud instance is the metadata service and its credentials, unless `CULVERT_BLOCK_LINK_LOCAL=false`. It guards `FORWARD` alone, so the server's own access to that service still works for external PKI on AWS. It also drops client-to-client traffic unless `CULVERT_CLIENT_ISOLATION=false`. Routing control with its egress allow-list is opt-in, in `CULVERT_FWD`. The OpenVPN path ships CNSA 1.0 classical crypto with hybrid ML-KEM key exchange ([cryptography](cryptography.md)).

**Reliability.** A child process that dies is restarted alone, with a growing delay. A sixth death within 5 minutes ends the container, except for the OIDC sign-in helper, which is restarted for as long as it takes.

A control the config asks for that fails to install stops the container. Serving clients while reporting a control that isn't there is the outcome being avoided. A CRL past its `nextUpdate` makes OpenVPN refuse every client, so the refresher reports remaining life on every cycle. A restart in the same network namespace keeps one copy of each rule, and removes the `wg0` an earlier run left before anything is served. A WireGuard start stops on a `wg0` culvert can't identify as its own, and never deletes it. Turning routing control off removes its chains, and `CULVERT_GUARD` goes once both the link-local guard and client isolation are off.

**Operations.** Upgrading is a new image and a recreated container. Health and metrics share one port, so one published port covers the operator surface and none of it rides on a VPN listener.

**Performance.** AES-256-GCM is the default, and the `mobile` profile puts ChaCha20-Poly1305 first. DCO moves the data path into the kernel where the host has the module ([performance](performance.md)).

## Why it's built this way

**One container, no control plane.** A VPN server is easy to install and hard to keep correct. Host scripts drift, and a management plane adds a database and a web UI to configure one daemon. With no state store, a replica is defined by its environment and volumes alone.

**Local disk is the PKI's source of truth.** In both modes OpenVPN reads the files under the PKI directory, and a remote provider is how they get updated, not the authority. That's what keeps an external deployment serving when the provider is unreachable.

**OpenVPN 2.7 or later.** The server config depends on 2.7 behaviour. 2.7 deprecates `persist-key` on the server, and its clients reject an unknown pushed option, which is why `block-outside-dns` isn't pushed. The build fails on an older package ([supply chain](supply-chain.md)).

**No kernel module in the image.** DKMS inside a container would compile against headers that aren't there, and the module has to be on the host anyway. Leaving it out drops a compiler toolchain from the image.

**Generated deployment files.** `deploy/` and the release's Helm chart render from culvert's scalo deployment contract, so the chart can't drift from the image it deploys.

## Diagram map

- Figure 1. L3 Components -- culvert, at the top of this page
  - [L4 Detail -- Edge fleet traffic](use-case-edge-fleet.md#reverse-admin-and-cgnat-addressing)
  - [L4 Detail -- Startup sequence](../CONTRIBUTING.md#startup-order), for contributors

## What's next

- Run it: the [README](../README.md) quick start, then a walkthrough from [the docs index](README.md#pick-a-deployment).
- Every setting: the README's configuration section.
- What's in the image and how the build checks it: [supply chain](supply-chain.md).
- Change culvert: the Context section of [CONTRIBUTING.md](../CONTRIBUTING.md#context), which has the startup order, the iptables ordering rules and the PKI invariants.
