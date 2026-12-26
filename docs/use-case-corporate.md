# Corporate access

Per-user certificates plus human SSO against your identity provider,
group gating, and a TCP fallback for hostile guest networks. This is the
`corporate` profile. Every connection then needs BOTH a valid client
certificate AND a live IdP login by the user that certificate was issued to.
The certificate proves the device, the OIDC login proves the person, and the
profile's login rule refuses a login whose IdP username is not the
certificate's CN.

`CULVERT_PROFILE=corporate` turns on:

- OpenVPN UDP primary plus a TCP fallback (hotel / captive-portal
  networks routinely drop UDP)
- OIDC SSO (`oauth2_enabled`, off without the profile)
- group gating (`oauth2_validate_groups`, default `vpn-users`)
- a login rule (`oauth2_validate_expression`) that the IdP's
  `preferred_username` is the certificate's CN, so one person's login can't
  carry another person's certificate
- full tunnel (common for compliance - all client traffic inspected and
  routed via the VPN, and `CULVERT_FULL_TUNNEL=false` flips it to split)
- a local CA to start, called `Acme VPN CA` from the profile's placeholder
  `org_name: Acme`, so set `CULVERT_ORG_NAME` to your organisation before the
  first start mints it

The profile sets defaults and nothing else. The OIDC secrets are yours to supply.
Connected clients can't reach each other unless you set
`CULVERT_CLIENT_ISOLATION=false`.

## 1. Supply the OIDC config

These come from the environment or your secret store - never commit them
into a profile or image:

| Variable | What it is |
|---|---|
| `CULVERT_OAUTH2_ISSUER` | Your IdP's issuer URL (discovery does the rest) |
| `CULVERT_OAUTH2_CLIENT_ID` | The app registration's client ID |
| `CULVERT_OAUTH2_CLIENT_SECRET` | Secret - from env / secret store |
| `CULVERT_OAUTH2_TLS_CERT` | TLS cert for the callback listener |
| `CULVERT_OAUTH2_TLS_KEY` | Key for that cert |

Most IdPs require HTTPS redirect URIs. The certificate has to cover `CULVERT_SERVER_CN` and be in date, or the server exits.

Set `CULVERT_OAUTH2_HTTP_SECRET` (session secret, `openssl rand -hex 16`)
as well. Left unset, the server generates a random one at every start.
`CULVERT_OAUTH2_CLIENT_SECRET`, the key behind `CULVERT_OAUTH2_TLS_KEY` and
`CULVERT_OAUTH2_HTTP_SECRET` are secrets - inject them via Kubernetes Secrets,
a secret store, or the External Secrets Operator, not into git. See the
Secrets Management section of [.env.example](../.env.example) for
identity-based ESO wiring on AWS / Azure / GCP / OpenBao.

OIDC works with any OIDC-compliant provider that supports discovery. Issuer
URL examples for Entra ID, Okta, Google, Keycloak and Auth0 are in
[.env.example](../.env.example).

## 2. Gate on a group

Restrict access to members of an IdP group:

```bash
-e CULVERT_OAUTH2_VALIDATE_GROUPS=vpn-users
```

Use your IdP's group identifier - GUIDs for Entra ID, names for most
others. A user outside the group can't connect even with a valid certificate.

The profile gates on `vpn-users`, and an empty `CULVERT_OAUTH2_VALIDATE_GROUPS=`
counts as unset, so the gate stays. To let any authenticated user in, mount a
file beside the profile, at `/etc/vpn/profiles/corporate.local.yaml`:

```yaml
oauth2_validate_groups: ""
```

The server warns at startup while the gate is off.

Some IdPs, Dex among them, send the groups claim only when the `groups` scope is
asked for. Without it every member is rejected. Set
`CULVERT_OAUTH2_SCOPES=openid,profile,email,groups` for those.

## 3. Publish the ports

- `1194/udp` - primary
- `1194/tcp` - fallback for networks that drop UDP
- `9000-9002/tcp` - the OAuth2 callback listeners

openvpn-auth-oauth2 runs one callback instance per enabled OpenVPN
listener: UDP uses `9000`, HTTPS `9001`, TCP `9002`. With the corporate
profile (UDP + TCP) you need `9000` and `9002`, and publishing the whole
`9000-9002` range is simplest. These ports must be reachable and their
`https://<server>:<port>/oauth2/callback` URLs registered with your IdP.

## 4. Per-user lifecycle

One certificate per person, not one shared config, named for the person's IdP
username (`preferred_username` on most IdPs):

```bash
# issue
docker exec -it <container> generate-client --name jsmith

# offboard
docker exec -it <container> revoke-client jsmith
```

The profile's rule is:

```text
auth.mode == 'non-interactive' || (has(token.claims.preferred_username) && openvpn.commonName == user.username)
```

openvpn-auth-oauth2 checks it at sign-in. A login whose ID token has no
`preferred_username` is rejected, because the username would otherwise fall back
to the certificate's CN and match itself. A token refresh keeps the session the
sign-in bound, so it skips the comparison.

- Client names take letters, digits, `-` and `_` only, at most 64 characters. Where IdP usernames
  carry `@` or `.`, such as `jsmith@example.com`, map them in your own rule,
  replacing the last comparison with
  `openvpn.commonName == user.username.split('@')[0].replace('.', '-')`.
- An IdP that sends no `preferred_username` needs a rule on a claim it does
  send, e.g. `has(token.claims.email) && ...`.
- `CULVERT_OAUTH2_CHECK_IPADDR=true` also refuses a login from a browser on a
  different IP from the VPN client. It is off by default, because a phone that
  signs in over IPv6 and tunnels over IPv4 fails it.
- To drop the rule, put `oauth2_validate_expression: ""` in the same
  `corporate.local.yaml` (an empty `CULVERT_OAUTH2_VALIDATE_EXPRESSION=` counts
  as unset). Any user in the group can then sign in with any valid certificate,
  and the server warns at startup.

`revoke-client` revokes the certificate, regenerates the CRL, sends `kill`
for the client on each listener's management socket, and removes the client's
files. A socket it can't reach is a warning, not a failure. The server's own
check, every `CULVERT_CRL_POLL_SECONDS` (60), then ends that session or restarts
the listener.

OpenVPN reads the CRL again as `nobody` at
each handshake, so the server makes its PKI directory searchable and the CRL
readable at start, or doesn't start. The revoked device then can't reconnect - independent of
whether the person can still log in to the IdP. Each gate stands alone:
revoke the cert to kill the device, disable the IdP account or drop the
group membership to kill the person.

## External PKI

The profile starts on a local CA. When the company CA must sign the
server certificate, switch to external PKI: set
`CULVERT_PKI_MODE=external` and the `CULVERT_SECRETS_*` variables
(file mounts, OpenBao, or AWS Secrets Manager). See
[External PKI in the README](../README.md#configuration) and the PKI Mode
section of [.env.example](../.env.example).

In external mode the server holds no CA key, so `revoke-client` and `generate-client` can't revoke or sign an OpenVPN certificate. Issue and revoke at your CA. Place the issued pair at `pki/issued/jsmith.crt` and `pki/private/jsmith.key`, then run `generate-client --config-only --name jsmith` for the client files.

A revocation reaches the server through `CULVERT_SECRETS_CRL_PATH`, and the server doesn't start without a CRL unless that path is `none`. `none` only lifts the need for a list at start. A `crl.pem` already in the PKI directory is still enforced and nothing renews it, so to run without one delete it and restart the container.

The server rejects a list older than the one in use, by CRL number or else by issue time, so get a current list from your CA. Taking an older one lets every client revoked since it was issued back in: delete `pki/crl.pem` and run `update-crl`. If `pki/crl.pem` goes while the server runs, OpenVPN keeps the last list it loaded until it restarts. A file it reads no list from admits no client.

A mounted file applies within `CULVERT_CRL_POLL_SECONDS` (60). OpenBao and AWS apply it at the next refresh, every `CULVERT_CRL_REFRESH_HOURS` (24), so run `update-crl` in the container to apply it at once. A failed fetch is retried within minutes.

Related pages:

- [vpn-client-setup.md](vpn-client-setup.md) - OAuth2-capable clients
  (OpenVPN Connect 3.4.0+ / OpenVPN GUI)
- [use-case-kubernetes.md](use-case-kubernetes.md) - running this deployment on
  the Helm chart with external PKI and metrics
- [use-case-travel.md](use-case-travel.md) - run the VPN over HTTPS for
  users on networks that block VPNs outright
- [addressing.md](addressing.md) - check the `10.8.0.0/22` default
  against your corporate addressing plan
