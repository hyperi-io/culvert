# Travel / hostile networks

For networks that block or throttle VPNs. Culvert can run listeners that
look like ordinary HTTPS, so protocol blocking doesn't see a VPN on the
wire. This is the `travel` profile. It has a cost - extra
listeners and a TLS certificate - so it is a deliberate opt-in, not a
default.

Read the [threat model](#what-this-defeats-and-what-it-doesnt) before you
rely on it.

## 1. Get a CA-signed TLS certificate first

It is as convincing as the certificate and no more. Get a CA-signed cert
for your server name (Let's Encrypt is fine). A self-signed cert defeats
the point - an inspector that hits a self-signed cert on port 443 has
found you.

Point culvert at the cert and key:

```bash
-e CULVERT_STUNNEL_CERT=/etc/vpn/tls/fullchain.pem
-e CULVERT_STUNNEL_KEY=/etc/vpn/tls/privkey.pem
```

Mount the actual files into the container at those paths. The same pair
covers both HTTPS-tunnelled listeners.

## 2. Turn on the profile

`CULVERT_PROFILE=travel` runs both protocols with their HTTPS-tunnelled
listeners, a full tunnel (a split tunnel leaks which sites you reach
directly), and mobile-tolerant timers:

- OpenVPN inside TLS on 443 (stunnel) - `CULVERT_HTTPS_ENABLED=true`,
  publish `443/tcp`. On the wire this is a TLS session on the HTTPS port
  with a valid certificate.
- WireGuard over WebSocket/TLS on 4443 (wstunnel) -
  `CULVERT_WG_HTTPS_TUNNEL_ENABLED=true`, publish `4443/tcp`. Same
  treatment for the WireGuard path (`4443` avoids colliding with
  stunnel on `443`).

Connected clients can't reach each other unless you set
`CULVERT_CLIENT_ISOLATION=false`.

Publish the ports you use:

```bash
-p 443:443/tcp     # OpenVPN via stunnel
-p 4443:4443/tcp   # WireGuard via wstunnel
```

wstunnel accepts any WebSocket upgrade by default, and WireGuard drops whatever
doesn't carry a known peer key. To reject an upgrade before it reaches
WireGuard, set a secret path prefix, for example `openssl rand -hex 16`:

```bash
CULVERT_WG_HTTPS_TUNNEL_PATH_PREFIX=<secret>
```

Clients issued after that set it as `WSTUNNEL_HTTP_UPGRADE_PATH_PREFIX`, which
keeps it out of the client's process list. The server reads it from a file rather
than its command line. A client config with `--http-upgrade-path-prefix` in its
command still shows the secret there, and `--status` doesn't mark it, so issue
that client again. To rotate, list `<new>,<old>`, reissue every client, then drop
`<old>`. `generate-client --status` lists the clients still issued with the old
one as STALE.

## 3. Generate a client

```bash
docker exec -it <container> generate-client --name laptop
```

For OpenVPN this emits, among the set, `laptop-https-split.ovpn`,
`laptop-https-full.ovpn`, and a matching `laptop-stunnel.conf`. For
WireGuard (the profile runs both protocols) it emits
`laptop/wg-https-split.conf` and `laptop/wg-https-full.conf`.

## 4. Connect through the tunnel

This profile runs a full tunnel, so the connection to the server has to stay outside it. The OpenVPN `.ovpn` files name that route for [an IPv4 server](vpn-client-setup.md#openvpn-over-https-stunnel). For WireGuard you add it yourself.

For OpenVPN, start stunnel, then connect the HTTPS profile through it:

```bash
# terminal 1: keep this running
stunnel laptop-stunnel.conf

# terminal 2
sudo openvpn --config laptop-https-full.ovpn
```

stunnel listens on `127.0.0.1:1195` and forwards to your server on
`443`, and the `.ovpn` connects to that local port.

For WireGuard, start the wstunnel client, then activate a `wg-https-`
config. The first lines of each `wg-https-*.conf` hold the exact command:

```bash
# Linux and macOS
wstunnel client -L 'udp://127.0.0.1:51820:127.0.0.1:51820' --tls-verify-certificate 'wss://vpn.example.com:4443'
# a full tunnel needs the server routed outside it first (Linux shown)
sudo ip route add <server address> via <your gateway>
# then activate laptop/wg-https-full.conf in your WireGuard client
```

```powershell
# Windows PowerShell
wstunnel client -L 'udp://127.0.0.1:51820:127.0.0.1:51820' --tls-verify-certificate 'wss://vpn.example.com:4443'
```

Behind an HTTP proxy, run `generate-client --name laptop --proxy proxy.example.com:8080` on the server, with `--config-only` added for a client that already has a certificate. It writes `laptop-proxy-split.ovpn`, `laptop-proxy-full.ovpn` and `laptop-proxy-stunnel.conf`. stunnel asks the proxy to `CONNECT` to the HTTPS listener, so start it with the proxy file and then connect a proxy `.ovpn`. For a proxy that wants a password, add `--proxy-auth` and replace `CHANGE_ME` in the stunnel file.

Full platform detail (install steps, one-liners, wrapper scripts, the
Windows path) is in
[vpn-client-setup.md](vpn-client-setup.md#running-the-vpn-over-https).

## What this defeats and what it doesn't

- It defeats protocol blocking. To on-path inspection the traffic is
  TLS on `443` (or `4443`) presenting a valid certificate for your
  server name. A censor that drops "things that look like OpenVPN or
  WireGuard" doesn't see either.
- It doesn't defeat an active-probing or flow-analysis censor. A censor
  that actively probes your endpoint, or does long-term traffic-flow
  analysis (timing, volume, connection duration), is playing a different
  game. This buys you "indistinguishable from HTTPS at a glance", not
  invisibility.
- A full tunnel routes your traffic but doesn't by itself settle DNS.
  The server pushes its DNS servers, and whether your client uses them to
  the exclusion of the network's resolver is up to the client. On
  Windows you must uncomment `block-outside-dns` in the `.ovpn` -
  without it applications can query the local network's resolver, which
  leaks the names you look up even though the traffic itself is tunnelled.
  It ships commented because OpenVPN 2.7 on Linux and macOS fails to
  start on an option it doesn't know. After connecting, check what
  resolver you are actually using before trusting the tunnel.

Use it where the barrier is protocol fingerprinting. Do not oversell it
to yourself where the adversary is nation-state grade and paying
attention to you specifically.

Related pages:

- [vpn-client-setup.md](vpn-client-setup.md#running-the-vpn-over-https)
  - installing stunnel / wstunnel and connecting on each platform
- [Cryptography and CNSA 2.0](cryptography.md)
  - what the crypto does and doesn't give you
- [use-case-corporate.md](use-case-corporate.md) - the same HTTPS listener
  as a managed corporate fallback with SSO
