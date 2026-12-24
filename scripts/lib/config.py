#  Project:      culvert
#  File:         config.py
#  Purpose:      Config dataclass and validation using scalo settings
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Configuration for culvert using scalo Dynaconf cascade.

All environment variables use the CULVERT_ prefix exclusively.
No legacy VPN_* or OPENVPN_* aliases.

Example:
    CULVERT_SERVER_CN=vpn.example.com
    CULVERT_PROTOCOL=both
    CULVERT_UDP_PORT=1194

"""

import ipaddress
import os
import re
import sys
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, NoReturn

from scalo.config import get_config
from scalo.logger import logger

# RFC 3986 unreserved characters: a prefix is one path segment, sent unencoded.
_PATH_PREFIX_RE = re.compile(r"[A-Za-z0-9._~-]+")


def _get_settings():
    """Create a fresh Dynaconf settings instance.

    Called each time from_settings() is invoked so that env var
    changes (e.g. in tests via monkeypatch) are always reflected.
    Loads an optional profile YAML via CULVERT_PROFILE.
    """
    additional: list[str] = []
    profile = os.environ.get("CULVERT_PROFILE", "").strip()
    if profile:
        if "/" in profile or profile.endswith(".yaml"):
            path = Path(profile)
        else:
            path = Path(f"/etc/vpn/profiles/{profile}.yaml")
        # Resolve to absolute: get_config() rebases a RELATIVE path onto
        # its own config_dir and silently skips it if missing, so a bare
        # relative CULVERT_PROFILE would pass the check below yet never
        # load. Resolving here keeps the existence check and the loader
        # looking at the same file.
        path = path.expanduser().resolve()
        if not path.exists():
            logger.error(f"CULVERT_PROFILE not found: {path}")
            sys.exit(1)
        additional.append(str(path))
    return get_config(
        env_prefix="CULVERT",
        additional_files=additional,
    )


class ValidationError(Exception):
    """Configuration validation error."""


def validate_ipv4(value: str, name: str) -> None:
    """Validate an IPv4 address."""
    if not value:
        return
    try:
        ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        raise ValidationError(f"{name}='{value}' is not a valid IPv4 address")


def validate_port(value: int, name: str) -> None:
    """Validate a port number."""
    if value < 1 or value > 65535:
        raise ValidationError(f"{name}={value} must be between 1 and 65535")


def validate_hostname(value: str, name: str) -> None:
    """Validate a hostname/FQDN."""
    if not value:
        raise ValidationError(f"{name} is required")
    pattern = (
        r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?"
        r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*$"
    )
    # fullmatch: a trailing newline satisfies `$` under match().
    if not re.fullmatch(pattern, value):
        raise ValidationError(f"{name}={value!r} is not a valid hostname")


def _as_text(value: Any) -> str:
    """Return a text setting as text, since scalo types an env value `[2001:db8::1]` as a list."""
    if isinstance(value, list):
        return "[" + ", ".join(str(item) for item in value) + "]"
    return value


def validate_endpoint(value: str, name: str) -> None:
    """Validate a dialable address: hostname, IPv4 literal, or bracketed IPv6.

    IPv6 literals must be bracketed because the emitted `Endpoint` and `remote`
    lines append `:port`, which is ambiguous against an unbracketed address.
    """
    if not value:
        raise ValidationError(f"{name} is required")

    if value.startswith("["):
        if not value.endswith("]"):
            raise ValidationError(f"{name}='{value}' is missing its closing bracket")
        try:
            ipaddress.IPv6Address(value[1:-1])
        except ValueError as exc:
            raise ValidationError(
                f"{name}='{value}' is not a valid bracketed IPv6 literal"
            ) from exc
        return

    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        pass
    else:
        return

    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        pass
    else:
        raise ValidationError(
            f"{name}='{value}' is an IPv6 literal and must be bracketed as"
            f" '[{value}]', since a port is appended to it"
        )

    validate_hostname(value, name)


def validate_dns_domain(value: str, name: str) -> None:
    """Validate the pushed DNS zone, tolerating a leading routing-domain `~`."""
    if not value:
        return
    validate_hostname(value.lstrip("~"), name)


def endpoint_inside_zone(endpoint: str, dns_domain: str) -> bool:
    """Whether the address clients dial sits inside the zone this VPN serves.

    A client resolves the endpoint before the tunnel exists, so a name in the
    served zone cannot be resolved when it is needed and the interface comes up
    with no endpoint and no error.
    """
    zone = dns_domain.strip().lstrip("~")
    if not zone or not endpoint:
        return False
    return endpoint == zone or endpoint.endswith(f".{zone}")


def validate_cidr_routes(value: str, name: str) -> None:
    """Validate comma-separated CIDR routes."""
    if not value:
        return
    for route in value.split(","):
        route = route.strip()
        try:
            ipaddress.IPv4Network(route, strict=False)
        except ipaddress.AddressValueError, ipaddress.NetmaskValueError:
            raise ValidationError(f"{name} contains invalid CIDR: '{route}'")


def validate_destinations(value: str, name: str) -> None:
    """Validate comma-separated allowed destinations: CIDR or CIDR:PORT/PROTO."""
    from lib.network import parse_destinations

    try:
        parse_destinations(value)
    except ValueError as exc:
        raise ValidationError(f"{name} entry {exc}") from exc


# OpenVPN's data-ciphers: names joined by ':', each optional behind a '?'.
_DATA_CIPHERS = re.compile(r"\??[A-Za-z0-9-]+(?::\??[A-Za-z0-9-]+)*")

# OpenVPN's own bounds for max-clients.
MAX_CLIENTS_RANGE = range(1, 16_777_216)


def validate_crl_days(value: int, invalid: str, name: str) -> None:
    """Validate the CRL lifetime: a positive whole number of days.

    `invalid` carries the original text when the raw setting could not be
    parsed as an integer at all, and `value` is then the 180 fallback.
    """
    if invalid:
        raise ValidationError(f"{name}='{invalid}' must be a whole number of days")
    if value <= 0:
        raise ValidationError(f"{name}={value} must be greater than 0")


def _subnet_or_none(network: str, netmask: str) -> str | None:
    """CIDR string for a network/netmask pair, or None if malformed."""
    try:
        return str(ipaddress.IPv4Network(f"{network}/{netmask}", strict=False))
    except ipaddress.AddressValueError, ipaddress.NetmaskValueError:
        return None


@dataclass
class Config:
    """Container configuration populated from scalo settings.

    All fields are read from CULVERT_* environment variables via the
    Dynaconf settings cascade. Use Config.from_settings() to construct.
    """

    # Server Identity
    # org_name identifies the deploying organisation. Used to derive
    # ca_cn when not explicitly set (e.g. org_name="Acme" -> ca_cn="Acme VPN CA").
    # Leave empty for a neutral default ("VPN CA").
    org_name: str = ""
    ca_cn: str = ""
    server_cn: str = ""
    key_type: str = "ec"
    key_size: str = "secp384r1"

    # The address clients dial, when it is not the certificate name. server_cn
    # cannot serve both -- clients match it with verify-x509-name and stunnel
    # checkHost, so repointing it breaks every issued client. Empty means "same
    # as server_cn". Takes a hostname, an IPv4 literal or a bracketed IPv6.
    external_endpoint: str = ""

    # OpenVPN data-channel ciphers (NCP negotiation). AES-256-GCM alone is the
    # CNSA default. ChaCha20-Poly1305 leaves the CNSA suite, so only a profile
    # adds it (the mobile profile does, for clients without AES-NI).
    data_ciphers: str = "AES-256-GCM"

    # PKI Mode
    pki_mode: str = "local"

    # PKI Paths
    pki_dir: Path = field(default=Path("/etc/vpn/pki"))
    server_conf: Path = field(default=Path("/etc/vpn/server/server.conf"))
    server_tcp_conf: Path = field(default=Path("/etc/vpn/server/server-tcp.conf"))
    server_https_conf: Path = field(default=Path("/etc/vpn/server/server-https.conf"))
    ccd_dir: Path = field(default=Path("/etc/vpn/server/ccd"))
    scripts_dir: Path = field(default=Path("/etc/vpn/scripts"))
    log_dir: Path = field(default=Path("/var/log/vpn"))
    stunnel_conf: Path = field(default=Path("/etc/vpn/server/stunnel.conf"))
    wg_conf: Path = field(default=Path("/etc/vpn/server/wg0.conf"))

    # Protocol selection
    protocol: str = "openvpn"

    # Tunnel addressing lives in 10.8.0.0/22, one /24 per listener. The
    # edge-fleet preset moves to CGNAT slices instead, and docs/addressing.md
    # covers when each applies. Cascade-overridable.

    # UDP Listener
    udp_enabled: bool = True
    udp_port: int = 1194
    udp_network: str = "10.8.0.0"
    udp_netmask: str = "255.255.255.0"

    # TCP Listener (opt-in)
    tcp_enabled: bool = False
    tcp_port: int = 1194
    tcp_network: str = "10.8.1.0"
    tcp_netmask: str = "255.255.255.0"

    # HTTPS Listener (via stunnel, opt-in)
    https_enabled: bool = False
    https_port: int = 443
    https_internal_port: int = 1195
    https_network: str = "10.8.2.0"
    https_netmask: str = "255.255.255.0"

    # stunnel TLS (required when HTTPS listener enabled)
    stunnel_cert: str = ""
    stunnel_key: str = ""

    # DNS
    dns1: str = "1.1.1.1"
    dns2: str = "1.0.0.1"
    dns_domain: str = ""

    # Routing
    full_tunnel: bool = False
    push_routes: str = ""

    # Routing control (opt-in FORWARD filtering). When enabled:
    # clients cannot reach each other (client_isolation, overridable),
    # nothing outside may initiate into the tunnels except
    # downstream_admin_cidrs, and if allowed_destinations is set clients
    # may only initiate to those entries, each a CIDR or CIDR:PORT/PROTO.
    routing_control_enabled: bool = False
    client_isolation: bool = True
    allowed_destinations: str = ""
    downstream_admin_cidrs: str = ""

    # Drop forwarded client traffic to 169.254.0.0/16. On by default, and
    # separate from routing_control_enabled because it must hold even on the
    # default configuration: on any cloud instance 169.254.169.254 is the
    # metadata service, and a client that routes it down the tunnel gets the
    # HOST's instance credentials back. Link-local is not routable past the link
    # anyway, so there is nothing legitimate to lose. Only forwarded traffic is
    # affected - the server's own access is untouched, which matters because
    # external PKI on AWS authenticates with those same instance credentials.
    block_link_local: bool = True

    # Network Profile -- a descriptive label only. Tuning is carried by the
    # profile YAML, not derived from this string.
    network_profile: str = "default"

    # Performance -- plain baseline defaults, which a profile YAML overrides
    sndbuf: int = 0
    rcvbuf: int = 0
    tun_mtu: int = 1500
    mssfix: int = 1450
    keepalive_ping: int = 10
    keepalive_timeout: int = 60

    # Server Limits
    max_clients: int | None = None
    reneg_sec: int = 3600

    # One issued identity may carry concurrent connections. On by default.
    # OpenVPN implements it as duplicate-cn. WireGuard cannot share a key at
    # all - the protocol keeps one endpoint per peer, so the server would answer
    # only the device that handshook last - and instead gets shared_client_slots
    # independent peers, each with its own keypair and tunnel IP.
    # Opting out makes every credential exclusive and forces a single slot.
    allow_shared_clients: bool = True
    shared_client_slots: int = 2

    # Logging
    log_mode: str = "file"
    verb: int = 3
    mute: int = 20

    # OAuth2/OIDC
    oauth2_enabled: bool = False
    oauth2_udp_enabled: bool = False
    oauth2_tcp_enabled: bool = False
    oauth2_https_enabled: bool = False
    oauth2_issuer: str = ""
    oauth2_client_id: str = ""
    oauth2_client_secret: str = ""
    oauth2_tls_cert: str = ""
    oauth2_tls_key: str = ""
    oauth2_http_secret: str = ""
    oauth2_scopes: str = "openid,profile,email"
    oauth2_validate_groups: str = ""
    # A CEL rule the login must pass, e.g. openvpn.commonName == user.username to
    # tie the IdP user to the certificate. Empty leaves the two unrelated.
    oauth2_validate_expression: str = ""
    # Refuse a login whose browser IP differs from the VPN client's IP.
    oauth2_check_ipaddr: bool = False
    oauth2_template: str = ""
    oauth2_assets_path: str = "/etc/openvpn-auth-oauth2/assets"
    oauth2_udp_port: int = 9000
    oauth2_https_port: int = 9001
    oauth2_tcp_port: int = 9002

    # WireGuard
    wg_port: int = 51820
    wg_network: str = "10.8.3.0/24"
    wg_mtu: int = 1420
    wg_persistent_keepalive: int = 25
    wg_https_tunnel_enabled: bool = False
    wg_https_tunnel_port: int = 4443
    # Secret upgrade-path prefixes wstunnel accepts, comma-separated. Empty
    # accepts any. Issued clients carry the first, so a rollover lists new,old.
    wg_https_tunnel_path_prefix: str = ""
    wg_post_up: str = ""
    wg_post_down: str = ""

    # Observability: ONE listener serves health probes always, and
    # /metrics when metrics_enabled
    metrics_enabled: bool = False
    metrics_addr: str = "0.0.0.0:9090"

    # OTel
    otel_enabled: bool = False
    otel_endpoint: str = ""
    otel_protocol: str = "grpc"
    # Kept for existing configs. TLS follows the endpoint scheme, http:// is plaintext.
    otel_insecure: bool = False

    crl_refresh_hours: int = 24

    # Seconds between looks at an external CRL file, so a revocation written to a
    # mounted Secret applies without waiting for crl_refresh_hours. 0 turns it off.
    # A shared WireGuard peers file is read on the same interval, from any provider.
    crl_poll_seconds: int = 60

    # Seconds between SIGTERM dropping readiness and the children being stopped,
    # for load balancers to stop sending new clients. Ends early with none left.
    drain_seconds: int = 10

    # Certificate lifetimes for local PKI, in days. Defaults keep the historical
    # 10-year CA / 2-year leaf. Raise them for a set-and-forget deployment that
    # has no rotation operator -- e.g. 7300 (20 years) so the server cert cannot
    # silently expire and strand the VPN. WireGuard has no expiry to configure.
    ca_expire_days: int = 3650
    cert_expire_days: int = 730
    crl_days: int = 180
    # The original text when CULVERT_CRL_DAYS could not be parsed as an
    # integer, so crl_days stays a plain int for every consumer.
    crl_days_invalid: str = ""

    # Client Download Server
    client_download_enabled: bool = False
    client_download_port: int = 8443
    client_download_bind: str = "127.0.0.1"
    client_download_token: str = ""
    client_download_tls_cert: str = ""
    client_download_tls_key: str = ""

    # Secrets / External PKI
    secrets_provider: str = ""
    secrets_ca_cert_path: str = ""
    secrets_server_cert_path: str = ""
    secrets_server_key_path: str = ""
    secrets_crl_path: str = ""
    # The tls-crypt-v2 server key. Optional for one server, REQUIRED to run
    # more than one: a client's tls-crypt-v2 key is derived from it, so a client
    # issued by one server cannot reach a sibling that minted a different key.
    secrets_tc_key_path: str = ""
    # The WireGuard server private key and peers file, set together and only with
    # external PKI, so that several servers can serve one tunnel address.
    secrets_wg_server_key_path: str = ""
    secrets_wg_peers_path: str = ""
    secrets_openbao_address: str = ""
    secrets_openbao_auth_method: str = ""
    secrets_openbao_token: str = ""
    secrets_openbao_role: str = ""
    secrets_aws_region: str = ""

    def __post_init__(self):
        """Apply network profile defaults and derived identity fields."""
        # "Acme" -> "Acme VPN CA", and an empty org_name -> "VPN CA".
        if not self.ca_cn:
            if self.org_name:
                self.ca_cn = f"{self.org_name} VPN CA"
            else:
                self.ca_cn = "VPN CA"

        # No hard-coded performance presets here: tuning is data, carried by the
        # profile YAML (profiles/*.yaml or a user-supplied file). network_profile
        # is only a label. Values arrive already set via the settings cascade.
        logger.debug(f"Network profile: {self.network_profile}")

        # Calculate max_clients if not explicitly set
        if self.max_clients is None:
            self.max_clients = self._calculate_max_clients()

        # The opt-out is the single source of truth for exclusivity: a leftover
        # slot count must not quietly keep issuing extra WireGuard peers. Only
        # counts above one are clamped, so an invalid count still reaches
        # validate() rather than being silently corrected into a valid one.
        if not self.allow_shared_clients and self.shared_client_slots > 1:
            self.shared_client_slots = 1

    def _calculate_max_clients(self) -> int:
        """Calculate max clients from CPU/RAM (container-aware)."""
        cpu_cores = self._get_cpu_cores()
        ram_gb = self._get_ram_gb()

        # Formula: min(CPU_cores * 64, RAM_GB * 650, 1000)
        cpu_limit = cpu_cores * 64
        ram_limit = int(ram_gb * 650)
        calculated = min(cpu_limit, ram_limit, 1000)
        calculated = max(calculated, 10)  # Minimum 10

        logger.debug(
            f"max-clients calculated: {calculated} ({cpu_cores} cores, {ram_gb}GB RAM)"
        )
        return calculated

    def _get_cpu_cores(self) -> int:
        """Get CPU core count (cgroup-aware).

        Handles fractional CPU limits correctly (e.g. 500m = 0.5 cores
        rounds up to 1).
        """
        import math

        # Try cgroup v2
        cpu_max = Path("/sys/fs/cgroup/cpu.max")
        if cpu_max.exists():
            try:
                content = cpu_max.read_text().strip()
                quota, period = content.split()
                if quota != "max":
                    return max(
                        1,
                        math.ceil(int(quota) / int(period)),
                    )
            except OSError, ValueError:
                pass

        # Try cgroup v1
        quota_path = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us")
        period_path = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us")
        if quota_path.exists() and period_path.exists():
            try:
                quota = int(quota_path.read_text().strip())
                period = int(period_path.read_text().strip())
                if quota > 0:
                    return max(
                        1,
                        math.ceil(quota / period),
                    )
            except OSError, ValueError:
                pass

        # Fall back to os.cpu_count()
        return os.cpu_count() or 1

    def _get_ram_gb(self) -> float:
        """Get RAM in GB (cgroup-aware).

        Returns float to handle sub-GB limits (e.g. 512Mi = 0.5).
        """
        # Try cgroup v2
        mem_max = Path("/sys/fs/cgroup/memory.max")
        if mem_max.exists():
            try:
                content = mem_max.read_text().strip()
                if content != "max":
                    return max(0.5, int(content) / (1024**3))
            except OSError, ValueError:
                pass

        # Try cgroup v1
        mem_limit = Path("/sys/fs/cgroup/memory/memory.limit_in_bytes")
        if mem_limit.exists():
            try:
                limit = int(mem_limit.read_text().strip())
                # Not effectively unlimited
                if limit < 9223372036854771712:
                    return max(0.5, limit / (1024**3))
            except OSError, ValueError:
                pass

        # Fall back to /proc/meminfo
        try:
            with open("/proc/meminfo") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        kb = int(line.split()[1])
                        return max(0.5, kb / (1024**2))
        except OSError, ValueError:
            pass

        return 0.5

    @classmethod
    def from_settings(cls) -> Config:
        """Build Config from scalo settings cascade.

        Reads all fields from Dynaconf settings with CULVERT_ env prefix.
        An unset, empty or 'auto' max_clients is None, sized in __post_init__.
        """
        s = _get_settings()
        _reject_valueless(s, [setting.name for setting in fields(cls)])

        raw_max = s.get("max_clients", None)
        if raw_max is None or str(raw_max).strip().lower() in ("", "auto"):
            max_clients = None
        else:
            max_clients = _settings_int(s, "max_clients", 0)

        crl_days, crl_days_invalid = _settings_crl_days(s)

        # Read per-listener OAuth2 with fallback to global
        oauth2_enabled = _settings_bool(s, "oauth2_enabled", False)
        oauth2_udp_enabled = _settings_bool(s, "oauth2_udp_enabled", oauth2_enabled)
        oauth2_tcp_enabled = _settings_bool(s, "oauth2_tcp_enabled", oauth2_enabled)
        oauth2_https_enabled = _settings_bool(s, "oauth2_https_enabled", oauth2_enabled)

        # network_profile is a descriptive label only. Performance tuning is
        # data: it comes from the loaded profile YAML (profiles/*.yaml, or a
        # user-supplied file via CULVERT_PROFILE), not from hard-coded presets.
        network_profile = s.get("network_profile", "default")

        return cls(
            # Server identity
            org_name=s.get("org_name", ""),
            server_cn=s.get("server_cn", ""),
            external_endpoint=_as_text(s.get("external_endpoint", "")),
            ca_cn=s.get("ca_cn", ""),
            key_type=s.get("key_type", "ec"),
            # scalo types CULVERT_KEY_SIZE=4096 as an int, and Easy-RSA takes text.
            key_size=str(s.get("key_size", "secp384r1")),
            data_ciphers=s.get("data_ciphers", "AES-256-GCM"),
            # PKI
            pki_mode=s.get("pki_mode", "local"),
            # Protocol
            protocol=s.get("protocol", "openvpn"),
            # UDP
            udp_enabled=_settings_bool(s, "udp_enabled", True),
            udp_port=_settings_int(s, "udp_port", 1194),
            udp_network=s.get("udp_network", "10.8.0.0"),
            udp_netmask=s.get("udp_netmask", "255.255.255.0"),
            # TCP
            tcp_enabled=_settings_bool(s, "tcp_enabled", False),
            tcp_port=_settings_int(s, "tcp_port", 1194),
            tcp_network=s.get("tcp_network", "10.8.1.0"),
            tcp_netmask=s.get("tcp_netmask", "255.255.255.0"),
            # HTTPS
            https_enabled=_settings_bool(s, "https_enabled", False),
            https_port=_settings_int(s, "https_port", 443),
            https_internal_port=_settings_int(s, "https_internal_port", 1195),
            https_network=s.get("https_network", "10.8.2.0"),
            https_netmask=s.get("https_netmask", "255.255.255.0"),
            # stunnel
            stunnel_cert=s.get("stunnel_cert", ""),
            stunnel_key=s.get("stunnel_key", ""),
            # DNS
            dns1=s.get("dns1", "1.1.1.1"),
            dns2=s.get("dns2", "1.0.0.1"),
            dns_domain=s.get("dns_domain", ""),
            # Routing
            full_tunnel=_settings_bool(s, "full_tunnel", False),
            push_routes=s.get("push_routes", ""),
            routing_control_enabled=_settings_bool(s, "routing_control_enabled", False),
            client_isolation=_settings_bool(s, "client_isolation", True),
            allowed_destinations=s.get("allowed_destinations", ""),
            downstream_admin_cidrs=s.get("downstream_admin_cidrs", ""),
            block_link_local=_settings_bool(s, "block_link_local", True),
            # Network profile + performance. Defaults are the plain baseline;
            # a profile YAML supplies any tuned values through the cascade.
            network_profile=network_profile,
            sndbuf=_settings_int(s, "sndbuf", 0),
            rcvbuf=_settings_int(s, "rcvbuf", 0),
            tun_mtu=_settings_int(s, "tun_mtu", 1500),
            mssfix=_settings_int(s, "mssfix", 1450),
            keepalive_ping=_settings_int(s, "keepalive_ping", 10),
            keepalive_timeout=_settings_int(s, "keepalive_timeout", 60),
            # Server limits
            max_clients=max_clients,
            reneg_sec=_settings_int(s, "reneg_sec", 3600),
            # Shared client connections
            allow_shared_clients=_settings_bool(s, "allow_shared_clients", True),
            shared_client_slots=_settings_int(s, "shared_client_slots", 2),
            # Logging
            log_mode=s.get("log_mode", "file"),
            verb=_settings_int(s, "verb", 3),
            mute=_settings_int(s, "mute", 20),
            # OAuth2
            oauth2_enabled=oauth2_enabled,
            oauth2_udp_enabled=oauth2_udp_enabled,
            oauth2_tcp_enabled=oauth2_tcp_enabled,
            oauth2_https_enabled=oauth2_https_enabled,
            oauth2_issuer=s.get("oauth2_issuer", ""),
            oauth2_client_id=s.get("oauth2_client_id", ""),
            oauth2_client_secret=s.get("oauth2_client_secret", ""),
            oauth2_tls_cert=s.get("oauth2_tls_cert", ""),
            oauth2_tls_key=s.get("oauth2_tls_key", ""),
            oauth2_http_secret=s.get("oauth2_http_secret", ""),
            oauth2_scopes=s.get("oauth2_scopes", "openid,profile,email"),
            oauth2_validate_groups=s.get("oauth2_validate_groups", ""),
            oauth2_validate_expression=s.get("oauth2_validate_expression", ""),
            oauth2_check_ipaddr=_settings_bool(s, "oauth2_check_ipaddr", False),
            oauth2_template=s.get("oauth2_template", ""),
            oauth2_assets_path=s.get(
                "oauth2_assets_path",
                "/etc/openvpn-auth-oauth2/assets",
            ),
            oauth2_udp_port=_settings_int(s, "oauth2_udp_port", 9000),
            oauth2_https_port=_settings_int(s, "oauth2_https_port", 9001),
            oauth2_tcp_port=_settings_int(s, "oauth2_tcp_port", 9002),
            # WireGuard
            wg_port=_settings_int(s, "wg_port", 51820),
            wg_network=s.get("wg_network", "10.8.3.0/24"),
            wg_mtu=_settings_int(s, "wg_mtu", 1420),
            wg_persistent_keepalive=_settings_int(s, "wg_persistent_keepalive", 25),
            wg_https_tunnel_enabled=_settings_bool(s, "wg_https_tunnel_enabled", False),
            wg_https_tunnel_port=_settings_int(s, "wg_https_tunnel_port", 4443),
            wg_https_tunnel_path_prefix=s.get("wg_https_tunnel_path_prefix", ""),
            wg_post_up=s.get("wg_post_up", ""),
            wg_post_down=s.get("wg_post_down", ""),
            # Observability
            metrics_enabled=_settings_bool(s, "metrics_enabled", False),
            metrics_addr=s.get("metrics_addr", "0.0.0.0:9090"),
            # OTel
            otel_enabled=_settings_bool(s, "otel_enabled", False),
            otel_endpoint=s.get("otel_endpoint", ""),
            otel_protocol=s.get("otel_protocol", "grpc"),
            otel_insecure=_settings_bool(s, "otel_insecure", False),
            crl_refresh_hours=_settings_int(s, "crl_refresh_hours", 24),
            crl_poll_seconds=_settings_int(s, "crl_poll_seconds", 60),
            drain_seconds=_settings_int(s, "drain_seconds", 10),
            # Certificate lifetimes (local PKI)
            ca_expire_days=_settings_int(s, "ca_expire_days", 3650),
            cert_expire_days=_settings_int(s, "cert_expire_days", 730),
            crl_days=crl_days,
            crl_days_invalid=crl_days_invalid,
            # Client download
            client_download_enabled=_settings_bool(s, "client_download_enabled", False),
            client_download_port=_settings_int(s, "client_download_port", 8443),
            client_download_bind=s.get("client_download_bind", "127.0.0.1"),
            client_download_token=s.get("client_download_token", ""),
            client_download_tls_cert=s.get("client_download_tls_cert", ""),
            client_download_tls_key=s.get("client_download_tls_key", ""),
            # Secrets / External PKI
            secrets_provider=s.get("secrets_provider", ""),
            secrets_ca_cert_path=s.get("secrets_ca_cert_path", ""),
            secrets_server_cert_path=s.get("secrets_server_cert_path", ""),
            secrets_server_key_path=s.get("secrets_server_key_path", ""),
            secrets_crl_path=s.get("secrets_crl_path", ""),
            secrets_tc_key_path=s.get("secrets_tc_key_path", ""),
            secrets_wg_server_key_path=s.get("secrets_wg_server_key_path", ""),
            secrets_wg_peers_path=s.get("secrets_wg_peers_path", ""),
            secrets_openbao_address=s.get("secrets_openbao_address", ""),
            secrets_openbao_auth_method=s.get("secrets_openbao_auth_method", ""),
            secrets_openbao_token=s.get("secrets_openbao_token", ""),
            secrets_openbao_role=s.get("secrets_openbao_role", ""),
            secrets_aws_region=s.get("secrets_aws_region", ""),
        )

    @property
    def client_endpoint(self) -> str:
        """The address issued client configs dial.

        Every address site reads this, and the certificate-identity sites
        (verify-x509-name, stunnel checkHost, EASYRSA_REQ_CN) keep reading
        server_cn.
        """
        return self.external_endpoint or self.server_cn

    @property
    def wg_shared_identity(self) -> bool:
        """Whether the WireGuard key and peers come from the secrets provider."""
        return self.pki_mode == "external" and bool(
            self.secrets_wg_server_key_path and self.secrets_wg_peers_path
        )

    @property
    def wg_https_tunnel_path_prefixes(self) -> list[str]:
        """The accepted wstunnel path prefixes, the one clients get first."""
        if not self.wg_https_tunnel_path_prefix.strip():
            return []
        return [p.strip() for p in self.wg_https_tunnel_path_prefix.split(",")]

    def validate(self) -> None:
        """Validate all configuration values.

        Raises SystemExit on validation failure.
        """
        logger.debug("Validating environment configuration...")

        errors: list[str] = []
        warnings: list[str] = []

        # Server CN -- required for OpenVPN, advisory for WireGuard-only.
        # The WireGuard server runtime does not use server_cn, but generated
        # client configs still want it for the Endpoint line.
        if self.protocol in ("openvpn", "both"):
            try:
                validate_hostname(self.server_cn, "CULVERT_SERVER_CN")
            except ValidationError as e:
                errors.append(str(e))
        elif not self.server_cn:
            warnings.append(
                "CULVERT_SERVER_CN is empty; WireGuard client configs"
                " will have an empty Endpoint"
            )

        # The address clients dial. Validated whether it was set explicitly or
        # inherited from server_cn, because the inherited case is the one that
        # ships broken.
        if self.external_endpoint:
            try:
                validate_endpoint(self.external_endpoint, "CULVERT_EXTERNAL_ENDPOINT")
            except ValidationError as e:
                errors.append(str(e))

        try:
            validate_dns_domain(self.dns_domain, "CULVERT_DNS_DOMAIN")
        except ValidationError as e:
            errors.append(str(e))

        if endpoint_inside_zone(self.client_endpoint, self.dns_domain):
            warnings.append(
                f"The address clients dial ('{self.client_endpoint}') is inside"
                f" CULVERT_DNS_DOMAIN='{self.dns_domain.lstrip('~')}', the zone"
                " this VPN serves, so clients cannot resolve it before the"
                " tunnel is up. Set CULVERT_EXTERNAL_ENDPOINT to a publicly"
                " resolvable name or a literal address."
            )

        # Ports
        for name, value in [
            ("CULVERT_UDP_PORT", self.udp_port),
            ("CULVERT_TCP_PORT", self.tcp_port),
            ("CULVERT_HTTPS_PORT", self.https_port),
        ]:
            try:
                validate_port(value, name)
            except ValidationError as e:
                errors.append(str(e))

        # Networks
        for name, value in [
            ("CULVERT_UDP_NETWORK", self.udp_network),
            ("CULVERT_TCP_NETWORK", self.tcp_network),
            ("CULVERT_HTTPS_NETWORK", self.https_network),
            ("CULVERT_DNS1", self.dns1),
            ("CULVERT_DNS2", self.dns2),
        ]:
            try:
                validate_ipv4(value, name)
            except ValidationError as e:
                errors.append(str(e))

        # Network/netmask pairs must form a valid subnet - setup_network derives
        # the NAT prefix from these, so a malformed netmask must fail here rather
        # than crash iptables setup at runtime.
        for name, network, netmask in [
            ("CULVERT_UDP", self.udp_network, self.udp_netmask),
            ("CULVERT_TCP", self.tcp_network, self.tcp_netmask),
            ("CULVERT_HTTPS", self.https_network, self.https_netmask),
        ]:
            try:
                ipaddress.IPv4Network(f"{network}/{netmask}", strict=False)
            except ipaddress.AddressValueError, ipaddress.NetmaskValueError:
                errors.append(
                    f"{name}_NETWORK/{name}_NETMASK is not a valid subnet:"
                    f" {network}/{netmask}"
                )

        # Push routes + routing-control CIDR lists
        for name, value in [
            ("CULVERT_PUSH_ROUTES", self.push_routes),
            ("CULVERT_DOWNSTREAM_ADMIN_CIDRS", self.downstream_admin_cidrs),
        ]:
            try:
                validate_cidr_routes(value, name)
            except ValidationError as e:
                errors.append(str(e))
        try:
            validate_destinations(
                self.allowed_destinations, "CULVERT_ALLOWED_DESTINATIONS"
            )
        except ValidationError as e:
            errors.append(str(e))

        # Rendered into every OpenVPN server config, so a newline would add a directive.
        if not _DATA_CIPHERS.fullmatch(self.data_ciphers):
            errors.append(
                f"CULVERT_DATA_CIPHERS={self.data_ciphers!r} must be cipher names"
                " separated by ':', e.g. AES-256-GCM:CHACHA20-POLY1305"
            )

        if (
            self.protocol in ("openvpn", "both")
            and self.max_clients not in MAX_CLIENTS_RANGE
        ):
            errors.append(
                f"CULVERT_MAX_CLIENTS={self.max_clients} must be 'auto' or between"
                f" {MAX_CLIENTS_RANGE.start} and {MAX_CLIENTS_RANGE.stop - 1}"
            )

        # The NAT rule and wg0's Address are built from it in every WireGuard mode.
        if self.protocol in ("wireguard", "both"):
            try:
                ipaddress.IPv4Network(self.wg_network, strict=False)
            except ValueError:
                errors.append(
                    f"CULVERT_WG_NETWORK={self.wg_network!r} is not an IPv4 CIDR"
                )

        if not self.routing_control_enabled and (
            self.allowed_destinations or self.downstream_admin_cidrs
        ):
            warnings.append(
                "routing-control CIDRs are set but"
                " CULVERT_ROUTING_CONTROL_ENABLED is false -"
                " no FORWARD filtering will be applied"
            )

        # PKI mode
        if self.pki_mode not in ("local", "external"):
            errors.append(
                f"CULVERT_PKI_MODE='{self.pki_mode}' must be 'local' or 'external'"
            )

        # CRL lifetime -- reaches Easy-RSA as EASYRSA_CRL_DAYS verbatim, so an
        # invalid value is rejected here rather than silently breaking revocation.
        try:
            validate_crl_days(self.crl_days, self.crl_days_invalid, "CULVERT_CRL_DAYS")
        except ValidationError as e:
            errors.append(str(e))

        # stunnel cert/key required when HTTPS listener enabled
        if self.https_enabled and self.protocol in (
            "openvpn",
            "both",
        ):
            if not self.stunnel_cert:
                errors.append(
                    "CULVERT_STUNNEL_CERT is required when HTTPS listener enabled"
                )
            if not self.stunnel_key:
                errors.append(
                    "CULVERT_STUNNEL_KEY is required when HTTPS listener enabled"
                )

        # The download server fails closed without a bearer token (the
        # served configs embed client private keys) - surface that as a
        # config error here instead of a mid-startup ValueError traceback
        if self.client_download_enabled and not self.client_download_token:
            errors.append(
                "CULVERT_CLIENT_DOWNLOAD_TOKEN is required when the client"
                " download server is enabled (configs embed private keys)"
            )

        if self.client_download_enabled and bool(self.client_download_tls_cert) != bool(
            self.client_download_tls_key
        ):
            errors.append(
                "CULVERT_CLIENT_DOWNLOAD_TLS_CERT and"
                " CULVERT_CLIENT_DOWNLOAD_TLS_KEY must be set together"
            )

        # wstunnel serves WSS with the same cert pair. Without it the
        # wstunnel server exits at startup and the HTTPS-tunnel port is dead
        if self.wg_https_tunnel_enabled and self.protocol in (
            "wireguard",
            "both",
        ):
            if not self.stunnel_cert:
                errors.append(
                    "CULVERT_STUNNEL_CERT is required when WireGuard over HTTPS enabled"
                )
            if not self.stunnel_key:
                errors.append(
                    "CULVERT_STUNNEL_KEY is required when WireGuard over HTTPS enabled"
                )

        # wstunnel matches each prefix as one segment of the upgrade path.
        prefixes = self.wg_https_tunnel_path_prefixes
        if any(not _PATH_PREFIX_RE.fullmatch(p) for p in prefixes):
            errors.append(
                "CULVERT_WG_HTTPS_TUNNEL_PATH_PREFIX entries must be non-empty and"
                " use only letters, digits, '.', '_', '~' and '-'"
            )

        # External PKI validation
        if self.pki_mode == "external":
            valid_providers = ("file", "openbao", "aws")
            if not self.secrets_provider:
                errors.append(
                    "CULVERT_SECRETS_PROVIDER is required when PKI_MODE=external"
                )
            elif self.secrets_provider not in valid_providers:
                errors.append(
                    f"CULVERT_SECRETS_PROVIDER="
                    f"'{self.secrets_provider}'"
                    f" must be one of {valid_providers}"
                )

            for field_name, var_name in [
                (
                    "secrets_ca_cert_path",
                    "CULVERT_SECRETS_CA_CERT_PATH",
                ),
                (
                    "secrets_server_cert_path",
                    "CULVERT_SECRETS_SERVER_CERT_PATH",
                ),
                (
                    "secrets_server_key_path",
                    "CULVERT_SECRETS_SERVER_KEY_PATH",
                ),
            ]:
                if not getattr(self, field_name):
                    errors.append(f"{var_name} is required when PKI_MODE=external")

            if self.secrets_provider == "openbao":
                if not self.secrets_openbao_address:
                    errors.append(
                        "CULVERT_SECRETS_OPENBAO_ADDRESS"
                        " is required for openbao provider"
                    )
                if (
                    self.secrets_openbao_auth_method == "kubernetes"
                    and not self.secrets_openbao_role
                ):
                    errors.append(
                        "CULVERT_SECRETS_OPENBAO_ROLE is required for kubernetes auth"
                    )

            if self.secrets_provider == "aws":
                if not self.secrets_aws_region:
                    errors.append(
                        "CULVERT_SECRETS_AWS_REGION is required for aws provider"
                    )

        wg_paths = (self.secrets_wg_server_key_path, self.secrets_wg_peers_path)
        if self.protocol in ("wireguard", "both") and any(wg_paths):
            both = (
                "CULVERT_SECRETS_WG_SERVER_KEY_PATH and CULVERT_SECRETS_WG_PEERS_PATH"
            )
            if not all(wg_paths):
                errors.append(f"{both} must be set together")
            elif self.pki_mode != "external":
                errors.append(f"{both} need CULVERT_PKI_MODE=external")

        if self.crl_poll_seconds < 0:
            errors.append(
                f"CULVERT_CRL_POLL_SECONDS={self.crl_poll_seconds} must be 0 or more"
            )

        if self.drain_seconds < 0:
            errors.append(
                f"CULVERT_DRAIN_SECONDS={self.drain_seconds} must be 0 or more"
            )

        # Shared client slots. Each WireGuard slot consumes one tunnel IP, so a
        # raised count shrinks how many clients the pool can hold. Only a count
        # above the shipped default warns: the default's cost is documented, and
        # a warning every stock deployment emits is one nobody reads.
        if self.shared_client_slots < 1:
            errors.append(
                f"CULVERT_SHARED_CLIENT_SLOTS={self.shared_client_slots}"
                " must be at least 1"
            )
        elif self.shared_client_slots > 2 and self.protocol in ("wireguard", "both"):
            try:
                usable = ipaddress.ip_network(
                    self.wg_network, strict=False
                ).num_addresses
                # .0 network, .1 server, .255 broadcast
                usable = max(0, usable - 3)
                warnings.append(
                    f"CULVERT_SHARED_CLIENT_SLOTS={self.shared_client_slots} means"
                    f" {self.wg_network} holds"
                    f" {usable // self.shared_client_slots} WireGuard clients"
                    f" instead of {usable}"
                )
            except ValueError:
                pass

        # Key type
        if self.key_type not in ("ec", "rsa"):
            errors.append(f"CULVERT_KEY_TYPE='{self.key_type}' must be 'ec' or 'rsa'")

        # Protocol
        if self.protocol not in ("openvpn", "wireguard", "both"):
            errors.append(
                f"CULVERT_PROTOCOL='{self.protocol}'"
                " must be openvpn, wireguard, or both"
            )

        # At least one listener (OpenVPN-specific)
        if self.protocol in ("openvpn", "both"):
            if not (self.udp_enabled or self.tcp_enabled or self.https_enabled):
                errors.append(
                    "At least one OpenVPN listener must be enabled (UDP, TCP, or HTTPS)"
                )

        # Subnet overlap across ALL enabled tunnel networks, for any protocol
        # combination -- guarantees no collision even when every listener is
        # opted in at once, not just when protocol=both.
        overlap_subnets = []
        if self.protocol in ("openvpn", "both"):
            candidates = []
            if self.udp_enabled:
                candidates.append(("OpenVPN-UDP", self.udp_network, self.udp_netmask))
            if self.tcp_enabled:
                candidates.append(("OpenVPN-TCP", self.tcp_network, self.tcp_netmask))
            if self.https_enabled:
                candidates.append(
                    ("OpenVPN-HTTPS", self.https_network, self.https_netmask)
                )
            for label, net, mask in candidates:
                # Skip malformed netmasks - already reported above, and invalid
                # input cannot be overlap-checked.
                subnet = _subnet_or_none(net, mask)
                if subnet is not None:
                    overlap_subnets.append((label, subnet))
        if self.protocol in ("wireguard", "both"):
            overlap_subnets.append(("WireGuard", self.wg_network))

        if len(overlap_subnets) > 1:
            try:
                from lib.wireguard import validate_subnets_no_overlap

                for err in validate_subnets_no_overlap(overlap_subnets):
                    errors.append(err)
            except ImportError:
                logger.warning(
                    "wireguard module not available, skipping subnet overlap check"
                )

        # OAuth2 validation
        any_oauth2 = (
            self.oauth2_udp_enabled
            or self.oauth2_tcp_enabled
            or self.oauth2_https_enabled
        )
        if any_oauth2:
            if not self.oauth2_issuer:
                errors.append(
                    "CULVERT_OAUTH2_ISSUER is required when OAuth2 is enabled"
                )
            elif not self.oauth2_issuer.startswith(("http://", "https://")):
                errors.append(
                    f"CULVERT_OAUTH2_ISSUER='{self.oauth2_issuer}' must be a valid URL"
                )
            elif self.oauth2_issuer.startswith("http://"):
                warnings.append(
                    "CULVERT_OAUTH2_ISSUER is plain http, so anyone on the path"
                    " to the identity provider can forge its discovery document"
                    " and signing keys"
                )

            if not self.oauth2_client_id:
                errors.append(
                    "CULVERT_OAUTH2_CLIENT_ID is required when OAuth2 is enabled"
                )

            if not self.oauth2_client_secret:
                errors.append(
                    "CULVERT_OAUTH2_CLIENT_SECRET is required when OAuth2 is enabled"
                )

            if not self.oauth2_tls_cert:
                errors.append(
                    "CULVERT_OAUTH2_TLS_CERT is required when OAuth2 is enabled"
                )
            elif not Path(self.oauth2_tls_cert).exists():
                warnings.append(
                    f"CULVERT_OAUTH2_TLS_CERT="
                    f"'{self.oauth2_tls_cert}' does not exist yet"
                )

            if not self.oauth2_tls_key:
                errors.append(
                    "CULVERT_OAUTH2_TLS_KEY is required when OAuth2 is enabled"
                )
            elif not Path(self.oauth2_tls_key).exists():
                warnings.append(
                    f"CULVERT_OAUTH2_TLS_KEY='{self.oauth2_tls_key}' does not exist yet"
                )

        # Report results
        for warning in warnings:
            logger.warning(f"CONFIG: {warning}")

        if errors:
            for error in errors:
                logger.error(f"CONFIG: {error}")
            logger.error(f"Configuration validation failed: {len(errors)} error(s)")
            sys.exit(1)

        logger.debug("Configuration validation passed")


_TRUE_WORDS = frozenset({"true", "1", "yes", "on"})
_FALSE_WORDS = frozenset({"false", "0", "no", "off"})


def _reject_setting(key: str, value: object, expected: str) -> NoReturn:
    """Stop startup on a setting that is not `expected`, instead of guessing."""
    logger.error(f"CULVERT_{key.upper()}={value!r} is not {expected}")
    sys.exit(1)


def _reject_valueless(s, keys: list[str]) -> None:
    """Stop startup on a YAML key with no value after its colon.

    It loads as None, and None read as False turns off client isolation, the
    link-local guard or a sign-in gate.
    """
    for key in keys:
        if s.get(key, "") is None:
            logger.error(
                f"{key} has no value in a config file. Give it one, or take the"
                " line out"
            )
            sys.exit(1)


def _settings_bool(s, key: str, default: bool) -> bool:
    """Read a boolean from settings with a default.

    A word that is neither true nor false stops startup: reading it as False
    would turn off the opt-out defaults (client isolation, the link-local guard)
    on a typo. An empty value reads as unset.
    """
    val = s.get(key, default)
    if isinstance(val, str):
        word = val.strip().lower()
        if not word:
            return default
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
        _reject_setting(key, val, "true or false")
    return bool(val)


def _settings_int(s, key: str, default: int) -> int:
    """Read an integer from settings with a default.

    Text that is not a whole number stops startup, so a mistyped port is not
    replaced by the default.
    """
    val = s.get(key, default)
    if val is None or val == "":
        return default
    if isinstance(val, int):
        return val
    try:
        return int(val)
    except ValueError, TypeError:
        _reject_setting(key, val, "a whole number")


def _settings_crl_days(s) -> tuple[int, str]:
    """Read CULVERT_CRL_DAYS as (value, invalid_raw).

    Unlike _settings_int, a non-numeric value does not stop the load: value
    falls back to 180 to keep crl_days a plain int, and invalid_raw carries the
    original text for validate() to reject.
    """
    val = s.get("crl_days", 180)
    if isinstance(val, int):
        return val, ""
    try:
        return int(val), ""
    except ValueError, TypeError:
        return 180, str(val)
