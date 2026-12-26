# Cryptography and CNSA 2.0

The OpenVPN path ships CNSA 1.0 classical crypto (AES-256-GCM, SHA-384, P-384)
with hybrid ML-KEM key exchange offered first. That is aligned to what can be
deployed rather than to the policy text. No commonly deployable OSS VPN stack is
fully CNSA 2.0, and the gap everywhere is ML-DSA.

What the defaults give you (OpenVPN, both the plain and the
HTTPS-tunnelled listeners):

- TLS 1.3 only (`tls-version-min 1.3`), no downgrade
- One TLS 1.3 suite, `TLS_AES_256_GCM_SHA384`, on the control channel and on
  the stunnel wrapper of the HTTPS listener
- Data channel AES-256-GCM only, SHA-384 control-channel auth. DCO needs an
  AEAD cipher rather than this one specifically. DCO itself needs the `ovpn`
  kernel module on the HOST (Linux 6.16+, or ovpn-backports). Without it
  OpenVPN encrypts in userspace and says so at startup
- Key exchange hybrid ML-KEM first: `SecP384r1MLKEM1024` (P-384 plus
  ML-KEM-1024), then `X25519MLKEM768`, then classical P-384 (`secp384r1`) for
  clients whose OpenSSL predates ML-KEM. Plain X25519 is not offered. The
  image's OpenSSL 3.5 carries the hybrid groups
- PKI defaults to EC P-384 certificates (`CULVERT_KEY_TYPE=ec`,
  `CULVERT_KEY_SIZE=secp384r1`), and RSA-4096 is available
  (`CULVERT_KEY_TYPE=rsa`, `CULVERT_KEY_SIZE=4096`)
- The local CA signs certificates and CRLs with SHA-384
- `tls-crypt-v2` wraps the TLS handshake in a pre-shared symmetric
  layer (metadata protection and DoS mitigation)

## Exceptions to the profile

The limits, for those cryptanalysis inclined:

- A CA and server certificate made by an earlier release stay signed with
  SHA-256. What that CA signs next uses SHA-384.
- `X25519MLKEM768` stays because a client on default OpenSSL offers it and not
  `SecP384r1MLKEM1024`, and would otherwise fall back to classical P-384. To
  drop it, mount your own templates over `/etc/vpn/server/*.conf.template`.
- ChaCha20-Poly1305 leaves the CNSA suite. Only the `mobile` profile adds it, to the OpenVPN data channel.
- WireGuard is outside CNSA by design. Its suite is fixed (Curve25519,
  ChaCha20-Poly1305, BLAKE2s) and not configurable, a property of the WireGuard
  protocol. Use the OpenVPN path where CNSA alignment matters.
- Post-quantum key exchange is hybrid, and the client decides which group it
  gets. A client on OpenSSL 3.5 or later with its default groups negotiates
  `X25519MLKEM768` (ML-KEM-768). CNSA 2.0's ML-KEM-1024 needs a client that
  offers `SecP384r1MLKEM1024` in its own `tls-groups`. The issued client
  configs set no `tls-groups`, because an older client refuses a group name it
  doesn't know. A client on an older OpenSSL negotiates classical P-384, and
  its session keys stay open to harvest-now-decrypt-later. The `tls-crypt-v2` pre-shared wrap protects only
  the handshake metadata. ML-DSA-87 authentication is not offered: the
  certificates are P-384 or RSA.
- On "fully CNSA 2.0": ML-KEM appears elsewhere - strongSwan 6.0+ ships
  `mlkem1024` for IKEv2, for instance. What no commonly deployable stack has is
  ML-DSA for authentication.

The cipher choice against throughput is in [performance.md](performance.md).
