#!/usr/bin/env python3
#  Project:      culvert
#  File:         generate-client.py
#  Purpose:      Generate VPN client certificates and configurations
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Generate OpenVPN and WireGuard client configurations.

Each run issues material for ONE named client: its own certificate and its
own tls-crypt-v2 key, so a client can be revoked individually. Pass --name
per user or per device. With OIDC SSO enabled, a live IdP login is required
on top of the certificate.

Tuned for OpenVPN 2.7+ with DCO, and for 4G/mobile links.

Usage: generate-client [options]

Without --name the client name derives from the server CN:
  vpn.example.com -> vpn-example-com

Outputs vary by --protocol flag:
  openvpn:   6 .ovpn files (3 listeners x 2 tunnel modes)
  wireguard: 2-4 .conf files PER DEVICE SLOT in <name>/ (split/full, plus
             the HTTPS-tunnelled pair when WireGuard-over-HTTPS is enabled)
  all:       both sets of files

A client identity carries CULVERT_SHARED_CLIENT_SLOTS concurrent connections by
default. OpenVPN allows that on one certificate. WireGuard cannot share a key,
so it gets one independent peer per slot.
"""

import argparse
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

# Allow importing lib/ modules from scripts directory (container and dev paths)
for _scripts_path in ["/etc/vpn/scripts", str(Path(__file__).parent)]:
    if _scripts_path not in sys.path:
        sys.path.insert(0, _scripts_path)

import scalo.logger  # noqa: E402
from lib.clients import (  # noqa: E402
    PROXY_SUFFIX,
    bundle_zip,
    client_files,
    collides_with_proxy_stunnel,
)
from lib.pki import (  # noqa: E402
    EASYRSA_DIR,
    client_tc_key_path,
    easyrsa_algorithm_env,
    easyrsa_env,
    validate_client_name,
)
from lib.process import restore_files, snapshot_files, write_secret  # noqa: E402
from scalo.logger import logger  # noqa: E402

# ===============================================================================
# Configuration
# ===============================================================================


class Config:
    """Client generation configuration.

    Wraps lib.config.Config (CULVERT_* cascade) and adds output_dir +
    dns_servers convenience fields used only by generate-client.
    """

    def __init__(self):
        """Load the CULVERT_* cascade and derive the client-generation fields."""
        from lib.config import Config as VpnConfig

        vpn = VpnConfig.from_settings()
        self._vpn = vpn
        self.pki_dir = vpn.pki_dir
        self.pki_mode = vpn.pki_mode
        self.output_dir = Path(os.environ.get("OUTPUT_DIR", "/etc/vpn/clients"))
        self.server_cn = vpn.server_cn
        self.client_endpoint = vpn.client_endpoint
        self.udp_port = vpn.udp_port
        self.tcp_port = vpn.tcp_port
        self.https_port = vpn.https_port
        self.key_type = vpn.key_type
        self.key_size = vpn.key_size
        self.cert_expire_days = vpn.cert_expire_days

        # WireGuard. wg_conf and the PostUp/PostDown hooks are needed because
        # issuing a client rewrites the server's own config: writing it anywhere
        # but wg_conf leaves the running server unaware of the peer, and dropping
        # the hooks would silently discard the operator's own firewall rules.
        self.wg_shared_identity = vpn.wg_shared_identity
        self.wg_network = vpn.wg_network
        self.wg_port = vpn.wg_port
        self.wg_mtu = vpn.wg_mtu
        self.wg_conf = vpn.wg_conf
        self.wg_post_up = vpn.wg_post_up
        self.wg_post_down = vpn.wg_post_down
        self.wg_persistent_keepalive = vpn.wg_persistent_keepalive
        self.wg_https_tunnel_enabled = vpn.wg_https_tunnel_enabled
        self.wg_https_tunnel_port = vpn.wg_https_tunnel_port
        self.wg_https_tunnel_path_prefixes = vpn.wg_https_tunnel_path_prefixes

        # Concurrent connections per client identity. Config already forces the
        # slot count to 1 when sharing is opted out.
        self.allow_shared_clients = vpn.allow_shared_clients
        self.shared_client_slots = vpn.shared_client_slots

        # DNS/routing
        self.dns_servers = [vpn.dns1, vpn.dns2]
        self.dns_domain = vpn.dns_domain
        self.push_routes = vpn.push_routes
        self.full_tunnel = vpn.full_tunnel

    def validate(self) -> None:
        """Validate the underlying CULVERT_* settings, exiting on error."""
        self._vpn.validate()


# ===============================================================================
# Validation
# ===============================================================================


def validate_wg_pubkey(key: str) -> bool:
    """Validate WireGuard public key shape (32 bytes base64, 44 chars).

    The key is written into peer files and interpolated into wg0.conf,
    so reject anything that is not a plain single-line key.
    """
    return re.fullmatch(r"[A-Za-z0-9+/]{43}=", key) is not None


def validate_proxy(proxy: str) -> bool:
    """Validate proxy format (host:port)."""
    matched = re.fullmatch(r"[a-zA-Z0-9._-]{1,253}:([0-9]{1,5})", proxy)
    return matched is not None and 1 <= int(matched[1]) <= 65535


# ===============================================================================
# Certificate Generation
# ===============================================================================


def generate_certificate(
    client_name: str,
    cert_days: int,
    pki_dir: Path,
    key_type: str = "ec",
    key_size: str = "secp384r1",
) -> None:
    """Generate client certificate using easy-rsa."""
    logger.debug("Generating client certificate...", client=client_name, days=cert_days)

    env = {
        **os.environ,
        **easyrsa_env(pki_dir),
        **easyrsa_algorithm_env(key_type, key_size),
        "EASYRSA_CERT_EXPIRE": str(cert_days),
        "EASYRSA_REQ_CN": client_name,
    }

    # Removed again on a failure: a key left behind blocks the next attempt.
    written = [
        path
        for path in (
            pki_dir / "private" / f"{client_name}.key",
            pki_dir / "reqs" / f"{client_name}.req",
        )
        if not path.exists()
    ]
    try:
        for step in (
            ["gen-req", client_name, "nopass"],
            ["sign-req", "client", client_name],
        ):
            subprocess.run(
                ["./easyrsa", *step],
                cwd=EASYRSA_DIR,
                env=env,
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
    except subprocess.CalledProcessError as exc:
        logger.error(f"Easy-RSA {exc.cmd[1]} failed: {exc.stderr.strip()}")
        for path in written:
            path.unlink(missing_ok=True)
        sys.exit(1)

    generate_tc_client_key(client_name, pki_dir)
    logger.info("Certificate generated successfully", client=client_name)


def generate_tc_client_key(client_name: str, pki_dir: Path) -> None:
    """Mint the client's tls-crypt-v2 key, wrapped by the server's tc.key."""
    logger.debug("Generating tls-crypt-v2 client key...")
    key_path = client_tc_key_path(pki_dir, client_name)
    key_path.parent.mkdir(mode=0o700, exist_ok=True)
    subprocess.run(
        [
            "openvpn",
            "--tls-crypt-v2",
            str(pki_dir / "tc.key"),
            "--genkey",
            "tls-crypt-v2-client",
            str(key_path),
        ],
        check=True,
        capture_output=True,
    )
    key_path.chmod(0o600)


# ===============================================================================
# .ovpn Configuration Generation
# ===============================================================================


def generate_ovpn_config(
    client_name: str,
    tunnel_mode: str,
    output_path: Path,
    protocol: str,
    cfg: Config,
    additional_routes: str = "",
    proxy_server: str = "",
    proxy_auth: bool = False,
) -> None:
    """Generate a single .ovpn configuration file."""
    # Determine remote line based on protocol
    server_route = ""
    stunnel_config = None
    if protocol == "udp":
        remote_line = f"remote {cfg.client_endpoint} {cfg.udp_port} udp"
        proto_desc = f"UDP {cfg.udp_port}"
    elif protocol == "tcp":
        remote_line = f"remote {cfg.client_endpoint} {cfg.tcp_port} tcp"
        proto_desc = f"TCP {cfg.tcp_port}"
    elif protocol == "tcp-https":
        # HTTPS tunnel via stunnel - connect to local stunnel on 1195
        # stunnel handles the TLS connection to server:443
        remote_line = "remote 127.0.0.1 1195 tcp"
        proto_desc = f"TCP {cfg.https_port} (HTTPS tunnel via stunnel)"

        # The proxy belongs HERE, in stunnel, not in the OpenVPN config.
        # OpenVPN's own remote is loopback, so an http-proxy directive there
        # would ask the corporate proxy to CONNECT to 127.0.0.1 - which it
        # refuses. stunnel is the process that actually reaches the server, so
        # it is the one that has to speak to the proxy.
        if proxy_server:
            proxy_host, proxy_port = proxy_server.split(":")
            stunnel_target = f"""connect = {proxy_host}:{proxy_port}

# Reach the server THROUGH the proxy: stunnel opens the TCP connection to the
# proxy and asks it to CONNECT onwards to the real endpoint. Corporate proxies
# generally only permit CONNECT to 443, which is exactly the port the HTTPS
# listener uses - that is the whole point of tunnelling over it.
protocol = connect
protocolHost = {cfg.client_endpoint}:{cfg.https_port}"""
            if proxy_auth:
                stunnel_target += """
protocolAuthentication = basic
protocolUsername = CHANGE_ME
protocolPassword = CHANGE_ME"""
            else:
                stunnel_target += """

# Add proxy authentication if needed - uncomment and fill in:
# protocolAuthentication = basic
# protocolUsername = your-username
# protocolPassword = your-password"""
        else:
            # stunnel splits at the last colon, and can't resolve a bracketed IPv6.
            host = cfg.client_endpoint.strip("[]")
            stunnel_target = f"connect = {host}:{cfg.https_port}"

        # A full tunnel, asked for here or pushed by the server, would carry
        # stunnel's own connection into itself.
        if tunnel_mode == "full" or cfg.full_tunnel:
            peer = proxy_host if proxy_server else cfg.client_endpoint
            if peer.startswith("["):
                logger.warning(
                    f"No route written for the IPv6 server {peer}: add one before"
                    " a full tunnel over HTTPS"
                )
            else:
                server_route = (
                    "# stunnel's own connection stays off the tunnel.\n"
                    f"route {peer} 255.255.255.255 net_gateway\n"
                )

        stunnel_name = (
            f"{client_name}-proxy-stunnel.conf"
            if proxy_server
            else (f"{client_name}-stunnel.conf")
        )
        stunnel_config = f"""# Culvert stunnel Client Configuration
# Run: stunnel {stunnel_name}
# Then connect with OpenVPN

# Foreground mode
foreground = yes

# TLS 1.3 only
sslVersionMin = TLSv1.3

# Client mode
client = yes

[openvpn-https]
accept = 127.0.0.1:1195
{stunnel_target}

# Verify server certificate
verifyChain = yes
CApath = /etc/ssl/certs
checkHost = {cfg.server_cn}
"""
    else:
        raise ValueError(f"Unknown protocol: {protocol}")

    mode_desc = f"{tunnel_mode} tunnel"
    if protocol == "tcp-https":
        mode_desc += " (HTTPS)"

    # Proxy configuration. Note what is NOT here: an http-proxy directive.
    # OpenVPN connects to the local stunnel, and stunnel is what talks to the
    # proxy - see the stunnel config built above. Putting it here instead makes
    # OpenVPN ask the proxy to CONNECT to 127.0.0.1, which cannot work.
    proxy_section = ""
    if proxy_server:
        mode_desc = f"{tunnel_mode} tunnel (PROXY MODE)"
        proto_desc = f"TCP {cfg.https_port} via proxy {proxy_server}"
        proxy_section = f"""
#===============================================================================
# PROXY MODE
#===============================================================================
# Egress goes through {proxy_server}. Start stunnel with
# {client_name}-proxy-stunnel.conf FIRST - it holds the proxy settings and does
# the CONNECT to {cfg.client_endpoint}:{cfg.https_port}. This file only ever talks to
# stunnel on loopback."""

    logger.debug(
        f"Creating config: {output_path.name}", protocol=proto_desc, mode=tunnel_mode
    )

    # Read certificate files
    ca_cert = (cfg.pki_dir / "ca.crt").read_text()
    client_key = (cfg.pki_dir / "private" / f"{client_name}.key").read_text()
    tc_key = client_tc_key_path(cfg.pki_dir, client_name).read_text()

    # Extract just the certificate (not the full chain info)
    result = subprocess.run(
        ["openssl", "x509", "-in", str(cfg.pki_dir / "issued" / f"{client_name}.crt")],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    client_cert = result.stdout

    # Build tunnel mode section
    if tunnel_mode == "full":
        tunnel_section = """\
#===============================================================================
# Full Tunnel Mode - ALL traffic through VPN
#===============================================================================
redirect-gateway def1 bypass-dhcp

# The tunnel carries IPv4 only. IPv6 is routed into it and refused there, so a
# dual-stack network cannot carry it around the VPN.
route-ipv6 2000::/3
block-ipv6

# WINDOWS ONLY: stops applications querying a DNS server outside the tunnel.
# Uncomment on Windows. Leave it commented everywhere else - OpenVPN 2.7 on
# Linux and macOS does not know the option and refuses to start.
#block-outside-dns
"""
    else:
        tunnel_section = """\
#===============================================================================
# Split Tunnel Mode - Only VPN network routes through VPN
#===============================================================================
# Routes are pushed by server
# Additional routes can be specified at generation time
"""
        if additional_routes:
            tunnel_section += "\n# Additional routes (specified at generation time)\n"
            for route in additional_routes.split(","):
                route = route.strip()
                if route:
                    tunnel_section += f"route {route}\n"

    # Generate timestamp
    timestamp = datetime.now(UTC).isoformat()

    # Build config
    config = f"""# Culvert Client Configuration
# Compatible with OpenVPN Connect (iOS, Android, Windows, macOS)
#
# Client: {client_name}
# Mode: {mode_desc}
# Protocol: {proto_desc}
# Server: {cfg.client_endpoint}
# Generated: {timestamp}
#
# Recommended client: OpenVPN Connect (https://openvpn.net/client/)

client
dev tun

#===============================================================================
# Server Connection
#===============================================================================
{remote_line}
{server_route}{proxy_section}

#===============================================================================
# Connection Settings
#===============================================================================
nobind

#===============================================================================
# CNSA 2.0 Security (TLS 1.3, AEAD ciphers)
#===============================================================================
tls-version-min 1.3
cipher AES-256-GCM
auth SHA384
remote-cert-tls server
verify-x509-name {cfg.server_cn} name

#===============================================================================
# MTU Optimization
#===============================================================================
tun-mtu 1400

#===============================================================================
# Security Hardening
#===============================================================================
# Compression disabled (VORACLE vulnerability)

#===============================================================================
# Logging
#===============================================================================
verb 3

{tunnel_section}
#===============================================================================
# Embedded Certificates (no external files needed)
#===============================================================================
<ca>
{ca_cert}</ca>

<cert>
{client_cert}</cert>

<key>
{client_key}</key>

<tls-crypt-v2>
{tc_key}</tls-crypt-v2>
"""

    # Write config
    write_secret(output_path, config)

    # Write stunnel config if HTTPS tunnel. The proxy variant gets its own
    # name: both are built from the same tcp-https branch, and proxy configs
    # are generated second, so a shared name means --proxy silently destroys
    # the direct-HTTPS stunnel config the same run just wrote.
    if stunnel_config:
        suffix = "-proxy-stunnel.conf" if proxy_server else "-stunnel.conf"
        stunnel_path = output_path.parent / f"{client_name}{suffix}"
        write_secret(stunnel_path, stunnel_config)
        logger.debug(f"  stunnel config: {stunnel_path}")


# ===============================================================================
# WireGuard Configuration Generation
# ===============================================================================


def generate_wireguard_configs(
    client_name: str,
    cfg: Config,
    pubkeys: list[str] | None = None,
    rotate: bool = False,
) -> None:
    """Generate WireGuard client configuration files.

    Issues cfg.shared_client_slots peers for the client, each with its own
    keypair and tunnel IP, so the identity can carry that many concurrent
    connections. Each slot gets split and full tunnel configs, plus the
    HTTPS-tunnelled variants when WireGuard-over-HTTPS is enabled.

    Supplied pubkeys select client-side key generation (no private key embedded
    in the config) and set the slot count, one key per slot. Otherwise each
    slot's keypair is retained across runs and rotated only when rotate is set.
    """
    from lib import wireguard

    wg_dir = cfg.pki_dir / "wireguard"
    peers_dir = wg_dir / "peers"
    peers_dir.mkdir(parents=True, exist_ok=True)

    with wireguard.peer_lifecycle_lock(cfg.pki_dir):
        # Generate or load server keys
        server_private, server_public = wireguard.generate_server_keys(cfg.pki_dir)

        slots = len(pubkeys) if pubkeys else cfg.shared_client_slots
        if slots > 1:
            logger.debug(
                "Issuing concurrent WireGuard device slots",
                client=client_name,
                slots=slots,
            )

        # Lowering the slot count does not retire the peers already issued above it:
        # they keep their key and their allocation, so the server still accepts them.
        # Reissuing must not delete a credential, so say so instead of doing it.
        surplus = wireguard.existing_peer_ids(cfg.pki_dir, client_name)[slots:]
        if surplus:
            logger.warning(
                "Client still has WireGuard peers above the configured slot count;"
                " they remain able to connect until revoked",
                client=client_name,
                slots=slots,
                surplus=", ".join(surplus),
                revoke=f"revoke-client --protocol wireguard {client_name}",
            )

        # A failure part way, or a live interface that refuses the new peers,
        # puts every file back: on disk the client is then exactly what the
        # kernel still accepts.
        touched = [cfg.wg_conf, wg_dir / "allocations.json"]
        for slot in range(1, slots + 1):
            peer = wireguard.peer_id(client_name, slot)
            touched += [peers_dir / f"{peer}.key", peers_dir / f"{peer}.pub"]
            touched += [
                cfg.output_dir / name
                for name in wireguard.client_config_names(
                    client_name, slot, cfg.wg_https_tunnel_enabled
                )
            ]
        saved = snapshot_files(touched)

        try:
            split_allowed_ips = wireguard.split_allowed_ips(
                cfg.push_routes, cfg.wg_network
            )
            full_allowed_ips = "0.0.0.0/0, ::/0"

            # Generate client configs
            configs_to_write: list[tuple[str, str]] = []

            for slot in range(1, slots + 1):
                peer = wireguard.peer_id(client_name, slot)

                # Each slot needs its own tunnel IP: two devices sharing one address
                # would be indistinguishable to the server's routing table.
                client_ip = wireguard.allocate_peer_ip(
                    cfg.pki_dir, cfg.wg_network, peer
                )
                logger.info("Allocated WireGuard IP", peer=peer, ip=client_ip)

                # Reuse the slot's keypair by default. Mint only when it does not exist
                # yet or rotate is requested. Regenerating it changes the server's
                # accepted peer and silently breaks configs already issued to that slot.
                if pubkeys:
                    client_private = None
                    client_public = pubkeys[slot - 1]
                    (peers_dir / f"{peer}.pub").write_text(client_public + "\n")
                    logger.debug(
                        "Using provided client public key (client-side key generation)",
                        peer=peer,
                    )
                else:
                    client_private, _ = wireguard.load_or_generate_client_keys(
                        cfg.pki_dir, peer, rotate=rotate
                    )

                # Clients carry the first prefix. The rest stay accepted for a rollover.
                https_path_prefix = next(iter(cfg.wg_https_tunnel_path_prefixes), "")

                # Everything the four variants share. Held in one place so a tunnel mode
                # cannot silently drift from the others -- they differ only in the
                # routes they claim, and the HTTPS pair in the port wstunnel listens on.
                peer_config = {
                    "client_private_key": client_private,
                    "client_ip": client_ip,
                    "server_public_key": server_public,
                    "server_endpoint": cfg.client_endpoint,
                    "server_port": cfg.wg_port,
                    "dns_servers": cfg.dns_servers,
                    "dns_domain": cfg.dns_domain,
                    "mtu": cfg.wg_mtu,
                    "persistent_keepalive": cfg.wg_persistent_keepalive,
                }

                for mode, allowed_ips in (
                    ("split", split_allowed_ips),
                    ("full", full_allowed_ips),
                ):
                    configs_to_write.append(
                        (
                            wireguard.client_config_name(client_name, slot, mode),
                            wireguard.generate_client_config(
                                **peer_config, allowed_ips=allowed_ips
                            ),
                        )
                    )

                    # HTTPS-tunnelled variant (WireGuard inside WebSocket/TLS)
                    if cfg.wg_https_tunnel_enabled:
                        configs_to_write.append(
                            (
                                wireguard.client_config_name(
                                    client_name, slot, mode, https=True
                                ),
                                wireguard.generate_https_tunnel_client_config(
                                    **peer_config,
                                    allowed_ips=allowed_ips,
                                    wstunnel_port=cfg.wg_https_tunnel_port,
                                    tls_server_name=cfg.server_cn,
                                    path_prefix=https_path_prefix,
                                ),
                            )
                        )

            # Write all config files
            for filename, content in configs_to_write:
                out_path = cfg.output_dir / filename
                out_path.parent.mkdir(mode=0o700, exist_ok=True)
                write_secret(out_path, content)
                logger.debug(f"Created WireGuard config: {out_path}")

            # Regenerate the server config with the new peer, at the path the server
            # itself uses, and push the peer list into the running interface. Written
            # anywhere else it is a file nothing reads, and left unsynced the client
            # cannot connect until the container restarts.
            alloc_file = wg_dir / "allocations.json"
            server_conf = wireguard.generate_server_config(
                private_key=server_private,
                network=cfg.wg_network,
                listen_port=cfg.wg_port,
                mtu=cfg.wg_mtu,
                peers_dir=peers_dir,
                alloc_file=alloc_file,
                post_up=cfg.wg_post_up,
                post_down=cfg.wg_post_down,
            )
            write_secret(cfg.wg_conf, server_conf)
            logger.info("Regenerated WireGuard server config", path=str(cfg.wg_conf))
            wireguard.sync_running_interface(cfg.wg_conf)
        except BaseException:
            restore_files(saved)
            raise


def _report_client_states(cfg: Config) -> bool:
    """Print issued-client freshness and return whether every row is current."""
    from lib.client_state import current_protocol_state, inspect_client_states

    try:
        rows = inspect_client_states(cfg.pki_dir, current_protocol_state(cfg))
    except (OSError, ValueError) as exc:
        logger.error(f"Cannot read the issued-client registry: {exc}")
        return False
    if not rows:
        print("No issued clients found.")
        return True

    for row in rows:
        detail = f": {', '.join(row.reasons)}" if row.reasons else ""
        print(f"{row.status} {row.client}{detail}")
    return all(row.status == "CURRENT" for row in rows)


def _record_generated_protocol(cfg: Config, client_name: str, protocol: str) -> None:
    """Record one protocol only after its complete generation path succeeds.

    A registry that cannot be written costs the freshness report, never the
    configs just issued, so the failure is a warning.
    """
    from lib.client_state import current_protocol_state, record_client_state

    state = {protocol: current_protocol_state(cfg)[protocol]}
    try:
        record_client_state(cfg.pki_dir, client_name, state)
    except (OSError, ValueError) as exc:
        logger.warning(
            f"Could not record {client_name}'s issued settings, so"
            f" generate-client --status cannot vouch for them: {exc}"
        )


# ===============================================================================
# Main
# ===============================================================================


def main() -> None:
    """Generate a client's OpenVPN and/or WireGuard config from the CLI args."""
    # culvert emits no spans, so no OTLP span exporter is started.
    scalo.logger.setup(otel_tracing=False)

    cfg = Config()

    # Unvalidated, a bad setting reaches a client file and fails only on
    # someone else's machine.
    cfg.validate()

    default_name = cfg.server_cn.replace(".", "-")

    parser = argparse.ArgumentParser(
        description="Generate VPN client configurations (OpenVPN and/or WireGuard)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
OpenVPN output files (6 total - 3 listeners x 2 tunnel modes):
  {{name}}-udp-split.ovpn   - UDP, split tunnel (fastest)
  {{name}}-udp-full.ovpn    - UDP, full tunnel
  {{name}}-tcp-split.ovpn   - TCP {cfg.tcp_port}, split tunnel (proxy fallback)
  {{name}}-tcp-full.ovpn    - TCP {cfg.tcp_port}, full tunnel
  {{name}}-https-split.ovpn - TCP {cfg.https_port} over TLS, split tunnel
  {{name}}-https-full.ovpn  - TCP {cfg.https_port} over TLS, full tunnel

WireGuard output files, PER DEVICE SLOT (2-4 per slot), in {{name}}/ because the
file name is the tunnel's interface name (15 characters at most):
  {{name}}/wg-split.conf       - Split tunnel
  {{name}}/wg-full.conf        - Full tunnel
  {{name}}/wg-https-split.conf - Over HTTPS, split tunnel (if enabled)
  {{name}}/wg-https-full.conf  - Over HTTPS, full tunnel (if enabled)

Slots 2+ carry the slot number ({{name}}/wg2-split.conf, ...). Each slot is an
independent peer with its own key and tunnel IP, which is what lets one client
identity hold {cfg.shared_client_slots} concurrent WireGuard connections.
Set CULVERT_ALLOW_SHARED_CLIENTS=false for one exclusive connection per client.

Protocol Configuration (from environment):
  Server CN:  {cfg.server_cn}
  UDP port:   {cfg.udp_port}
  TCP port:   {cfg.tcp_port}
  HTTPS port: {cfg.https_port}
  WG port:    {cfg.wg_port}
  WG network: {cfg.wg_network}

Examples:
  generate-client                              # Both protocols, default name
  generate-client --protocol openvpn           # OpenVPN only
  generate-client --protocol wireguard         # WireGuard only
  generate-client --protocol wireguard --pubkey <base64key>
  generate-client --routes 10.1.0.0/16,192.168.1.0/24
  generate-client --proxy proxy.corp.com:8080
  generate-client --name custom-vpn            # Override name (rare)
""",
    )
    parser.add_argument(
        "--name",
        help=(
            f"Client/file name (default: {default_name})."
            f" Must not end in {PROXY_SUFFIX}."
        ),
    )
    parser.add_argument(
        "--output", help=f"Output directory (default: {cfg.output_dir})"
    )
    parser.add_argument(
        "--protocol",
        choices=["openvpn", "wireguard", "all"],
        default="all",
        help="VPN protocol to generate configs for (default: all)",
    )
    parser.add_argument(
        "--pubkey",
        action="append",
        metavar="KEY",
        help=(
            "WireGuard client public key (client-side key generation mode)."
            " Repeat once per concurrent device slot; overrides"
            " CULVERT_SHARED_CLIENT_SLOTS."
        ),
    )
    parser.add_argument(
        "--routes", help="Additional routes for split tunnel (comma-separated)"
    )
    parser.add_argument(
        "--days",
        type=int,
        default=None,
        help=(
            "Client certificate validity in days (default: CULVERT_CERT_EXPIRE_DAYS)"
        ),
    )
    parser.add_argument(
        "--config-only",
        action="store_true",
        help="Regenerate configs only (skip cert creation)",
    )
    parser.add_argument(
        "--rotate",
        action="store_true",
        help=(
            "Mint a fresh WireGuard client keypair, replacing the retained one."
            " Invalidates the client's existing WireGuard configs."
        ),
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Report CURRENT, STALE, or UNKNOWN for every issued client and exit",
    )
    parser.add_argument("--proxy", help="HTTP CONNECT proxy (HOST:PORT)")
    parser.add_argument(
        "--proxy-auth", action="store_true", help="Add proxy auth placeholder"
    )

    args = parser.parse_args()

    if args.status:
        raise SystemExit(0 if _report_client_states(cfg) else 1)

    # Apply arguments
    client_name = args.name or default_name
    if args.output:
        cfg.output_dir = Path(args.output)
    additional_routes = args.routes or ""

    generate_openvpn = args.protocol in ("openvpn", "all")
    generate_wg = args.protocol in ("wireguard", "all")

    # Validate
    if not validate_client_name(client_name):
        logger.error(
            f"Invalid client name '{client_name}'. "
            "Use only alphanumeric, dash, underscore."
        )
        sys.exit(1)

    # Config-only reissues write the same files, so the refusal covers them too.
    if collides_with_proxy_stunnel(client_name):
        logger.error(
            f"Client name '{client_name}' must not end in '{PROXY_SUFFIX}': "
            f"generate-client --proxy writes '<client>{PROXY_SUFFIX}-stunnel.conf', "
            "so this client would overwrite the stunnel config of the client "
            "named without that suffix. Choose another --name."
        )
        sys.exit(1)

    if args.proxy and not validate_proxy(args.proxy):
        logger.error("Invalid proxy format. Use HOST:PORT (e.g., proxy.corp.com:8080)")
        sys.exit(1)

    if generate_wg and cfg.wg_shared_identity:
        logger.error(
            "The WireGuard key is shared (CULVERT_SECRETS_WG_PEERS_PATH), so this"
            " server issues no WireGuard clients: add a [Peer] block for the client"
            " to the peers file. Use --protocol openvpn for OpenVPN files."
        )
        sys.exit(1)

    if args.pubkey and not generate_wg:
        logger.error("--pubkey is only valid with --protocol wireguard or all")
        sys.exit(1)

    for key in args.pubkey or []:
        if not validate_wg_pubkey(key):
            logger.error(
                "Invalid WireGuard public key: expected 44-char base64"
                f" (wg pubkey output), got '{key}'"
            )
            sys.exit(1)

    if args.pubkey and len(set(args.pubkey)) != len(args.pubkey):
        logger.error(
            "Duplicate --pubkey values: each device slot needs its own keypair,"
            " or the slots cannot be connected at the same time"
        )
        sys.exit(1)

    if args.pubkey and len(args.pubkey) > 1 and not cfg.allow_shared_clients:
        logger.error(
            f"{len(args.pubkey)} --pubkey values given but"
            " CULVERT_ALLOW_SHARED_CLIENTS=false, which allows one slot per client"
        )
        sys.exit(1)

    if generate_wg:
        from lib import wireguard

        last_slot = len(args.pubkey) if args.pubkey else cfg.shared_client_slots
        try:
            wireguard.client_config_names(
                client_name, last_slot, cfg.wg_https_tunnel_enabled
            )
        except ValueError as exc:
            logger.error(f"{exc}. Issue fewer device slots.")
            sys.exit(1)

    # An unset --days falls back to the configured cert lifetime, so a
    # deployment with a long CULVERT_CERT_EXPIRE_DAYS issues clients to match.
    cert_days = args.days if args.days is not None else cfg.cert_expire_days

    logger.debug(f"Generating client: {client_name}")
    logger.debug(f"  Protocol: {args.protocol}")
    if generate_openvpn:
        logger.debug(f"  Certificate validity: {cert_days} days")
        logger.debug(f"  UDP port: {cfg.udp_port}")
        logger.debug(f"  TCP port: {cfg.tcp_port}")
    if generate_wg:
        logger.debug(f"  WireGuard port: {cfg.wg_port}")
        logger.debug(f"  WireGuard network: {cfg.wg_network}")
    if args.proxy:
        logger.debug(f"  HTTP Proxy: {args.proxy}")

    # Create output directory
    cfg.output_dir.mkdir(parents=True, exist_ok=True)

    ovpn_written = 0

    # ---- OpenVPN ----
    if generate_openvpn:
        if not (cfg.pki_dir / "ca.crt").exists():
            logger.error("PKI not initialized. Start the server first.")
            sys.exit(1)

        cert_path = cfg.pki_dir / "issued" / f"{client_name}.crt"
        key_path = cfg.pki_dir / "private" / f"{client_name}.key"
        if args.config_only:
            if not cert_path.exists() or not key_path.exists():
                logger.error(
                    f"Config-only mode needs {cert_path} and {key_path}:"
                    f" {client_name} has no certificate and key to build configs from"
                )
                sys.exit(1)
            logger.debug("Config-only mode: using existing certificate")
            # An externally issued pair arrives without one.
            if not client_tc_key_path(cfg.pki_dir, client_name).exists():
                generate_tc_client_key(client_name, cfg.pki_dir)
        elif cfg.pki_mode == "external":
            logger.error(
                "CULVERT_PKI_MODE=external: the CA key is not on this server, so"
                f" generate-client cannot sign a certificate for {client_name}."
                f" Issue it at your CA, place the certificate at {cert_path} and its"
                f" key at {key_path}, then run generate-client --config-only"
                f" --name {client_name}."
            )
            sys.exit(1)
        else:
            if cert_path.exists():
                logger.warning(f"Client certificate already exists: {client_name}")
                logger.error(
                    "Use revoke-client to revoke first, "
                    "or use --config-only to regenerate configs"
                )
                sys.exit(1)
            # Easy-RSA in batch mode overwrites an existing key without asking.
            if key_path.exists():
                logger.error(
                    f"{key_path} exists with no certificate beside it. Refusing"
                    " to overwrite key material: remove it, or choose another --name."
                )
                sys.exit(1)
            generate_certificate(
                client_name,
                cert_days,
                cfg.pki_dir,
                key_type=cfg.key_type,
                key_size=cfg.key_size,
            )

        # Generate 6 config files: 3 protocols x 2 tunnel modes
        configs = [
            ("udp", "split", additional_routes),
            ("udp", "full", ""),
            ("tcp", "split", additional_routes),
            ("tcp", "full", ""),
            ("tcp-https", "split", additional_routes),
            ("tcp-https", "full", ""),
        ]

        # Map protocol to filename suffix
        proto_names = {"udp": "udp", "tcp": "tcp", "tcp-https": "https"}

        for protocol, mode, routes in configs:
            proto_name = proto_names[protocol]
            output_path = cfg.output_dir / f"{client_name}-{proto_name}-{mode}.ovpn"
            generate_ovpn_config(
                client_name,
                mode,
                output_path,
                protocol,
                cfg,
                additional_routes=routes,
            )
            ovpn_written += 1

        # Generate proxy configs if specified
        if args.proxy:
            for mode, routes in [("split", additional_routes), ("full", "")]:
                output_path = cfg.output_dir / f"{client_name}-proxy-{mode}.ovpn"
                generate_ovpn_config(
                    client_name,
                    mode,
                    output_path,
                    "tcp-https",
                    cfg,
                    additional_routes=routes,
                    proxy_server=args.proxy,
                    proxy_auth=args.proxy_auth,
                )
                ovpn_written += 1

        _record_generated_protocol(cfg, client_name, "openvpn")

    # ---- WireGuard ----
    if generate_wg:
        from lib.wireguard import WireGuardSyncError

        try:
            generate_wireguard_configs(
                client_name=client_name,
                cfg=cfg,
                pubkeys=args.pubkey,
                rotate=args.rotate,
            )
        except WireGuardSyncError as exc:
            logger.error(
                f"WireGuard issue for {client_name} FAILED and was rolled back: {exc}."
                " The running server still accepts the keys it had before, and the"
                " files on disk match them."
            )
            sys.exit(1)
        _record_generated_protocol(cfg, client_name, "wireguard")

    # Copy vpn-client-setup.md to output directory
    setup_doc_src = Path("/etc/vpn/docs/vpn-client-setup.md")
    setup_doc_dst = cfg.output_dir / "vpn-client-setup.md"
    if setup_doc_src.exists():
        import shutil

        shutil.copy2(setup_doc_src, setup_doc_dst)
        logger.debug(f"  Documentation: {setup_doc_dst}")

    # Bundle this client's files into <name>.zip for easy hand-off. Per client,
    # not one archive of every client, so one client's private keys are never
    # packaged alongside another's. Regenerated each run so it tracks the
    # current configs.
    bundle = bundle_zip(
        cfg.output_dir, client_name, client_files(cfg.output_dir, client_name)
    )

    # Detail is debug output: the stdout line below reports the result.

    if generate_openvpn:
        if not args.config_only:
            logger.debug("OpenVPN certificate files:")
            logger.debug(f"  Certificate:  {cfg.pki_dir}/issued/{client_name}.crt")
            logger.debug(f"  Private key:  {cfg.pki_dir}/private/{client_name}.key")
            logger.debug(
                f"  TLS key:      {client_tc_key_path(cfg.pki_dir, client_name)}"
            )

        logger.debug("OpenVPN configuration files (6 total):")
        logger.debug(f"  UDP {cfg.udp_port} (fastest, use first):")
        logger.debug(f"    {cfg.output_dir}/{client_name}-udp-split.ovpn")
        logger.debug(f"    {cfg.output_dir}/{client_name}-udp-full.ovpn")
        logger.debug(f"  TCP {cfg.tcp_port} (fallback when UDP blocked):")
        logger.debug(f"    {cfg.output_dir}/{client_name}-tcp-split.ovpn")
        logger.debug(f"    {cfg.output_dir}/{client_name}-tcp-full.ovpn")
        logger.debug(
            f"  TCP {cfg.https_port} over TLS (networks that only pass HTTPS):"
        )
        logger.debug(f"    {cfg.output_dir}/{client_name}-https-split.ovpn")
        logger.debug(f"    {cfg.output_dir}/{client_name}-https-full.ovpn")

        if args.proxy:
            logger.debug(f"  Proxy configs (via {args.proxy}):")
            logger.debug(f"    {cfg.output_dir}/{client_name}-proxy-split.ovpn")
            logger.debug(f"    {cfg.output_dir}/{client_name}-proxy-full.ovpn")

    if generate_wg:
        from lib import wireguard

        slots = len(args.pubkey) if args.pubkey else cfg.shared_client_slots
        wg_dir = cfg.pki_dir / "wireguard"

        logger.debug(f"WireGuard configuration files ({slots} device slot(s)):")
        for slot in range(1, slots + 1):
            for name in wireguard.client_config_names(
                client_name, slot, cfg.wg_https_tunnel_enabled
            ):
                logger.debug(f"    {cfg.output_dir}/{name}")
        logger.debug("WireGuard peer keys:")
        for peer in wireguard.peer_ids(client_name, slots):
            logger.debug(f"    {wg_dir}/peers/{peer}.pub")
        if slots > 1:
            logger.debug(
                "Each slot is a separate device: give one config per device, and"
                " never the same slot to two, or they cannot connect at once."
            )

    logger.debug("Usage:")
    if generate_openvpn:
        logger.debug("  1. Try UDP first (fastest, lowest latency)")
        logger.debug(f"  2. If UDP blocked, try TCP on port {cfg.tcp_port}")
        logger.debug(f"  3. If still blocked, try over TLS (TCP {cfg.https_port})")
        logger.debug("  4. Split = VPN routes only, Full = all traffic through VPN")
    if generate_wg:
        logger.debug("  WireGuard: Import .conf into WireGuard client app")
        if cfg.wg_https_tunnel_enabled:
            logger.debug(
                "  Over HTTPS: run wstunnel first, then activate a wg-https config"
            )

    parts = []
    if generate_openvpn:
        parts.append(f"{ovpn_written} OpenVPN configs")
    if generate_wg:
        from lib import wireguard

        slots = len(args.pubkey) if args.pubkey else cfg.shared_client_slots
        wg_written = sum(
            len(
                wireguard.client_config_names(
                    client_name, slot, cfg.wg_https_tunnel_enabled
                )
            )
            for slot in range(1, slots + 1)
        )
        parts.append(f"{wg_written} WireGuard configs")
    verb = "Regenerated" if args.config_only else "Issued"
    bundled = f", bundled as {bundle.name}" if bundle else ""
    print(f"{verb} {client_name}: {' and '.join(parts)} in {cfg.output_dir}{bundled}")


if __name__ == "__main__":
    main()
