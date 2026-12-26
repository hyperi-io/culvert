#  Project:      culvert
#  File:         oauth2.py
#  Purpose:      OIDC SSO setup via openvpn-auth-oauth2
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""OAuth2/OIDC SSO configuration for culvert.

Manages openvpn-auth-oauth2 instances: one per enabled listener.
Validates TLS certificates against server CN, generates per-listener
configs, and configures OpenVPN management interfaces.
"""

import re
import secrets
import sys
import time
from pathlib import Path

import yaml
from scalo.logger import logger

from lib.config import openvpn_listeners
from lib.management import RUN_DIR, relay_socket
from lib.process import run, write_secret

# How long OpenVPN has to create a management socket after it is launched.
MANAGEMENT_SOCKET_SECONDS = 30


def _appears(path: Path, seconds: float) -> bool:
    """Whether path exists within seconds."""
    deadline = time.monotonic() + seconds
    while not path.exists():
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)
    return True


def validate_oauth2_tls_cert(cert_path: str, server_cn: str) -> None:
    """Validate that the TLS certificate covers the server CN."""
    if not Path(cert_path).exists():
        logger.error(f"OAuth2 TLS certificate not found: {cert_path}")
        sys.exit(1)

    # Extract CN from certificate (argv form: cert_path is
    # operator-supplied and must not pass through a shell)
    result = run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-subject"],
        capture=True,
        check=False,
    )
    cert_cn = ""
    if result.returncode == 0:
        # Depending on its version, openssl prints "CN = name" or "CN=name".
        match = re.search(r"CN\s*=\s*([^,/\n]+)", result.stdout)
        if match:
            cert_cn = match.group(1).strip()

    # Extract SANs
    result = run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-text"],
        capture=True,
        check=False,
    )
    cert_sans = []
    if result.returncode == 0:
        for line in result.stdout.split("\n"):
            if "DNS:" in line:
                for part in line.split(","):
                    if "DNS:" in part:
                        cert_sans.append(part.split("DNS:")[-1].strip())

    matched = False

    if cert_cn == server_cn:
        matched = True

    if cert_cn.startswith("*."):
        wildcard_domain = cert_cn[2:]
        server_domain = server_cn.split(".", 1)[-1] if "." in server_cn else ""
        if server_domain == wildcard_domain:
            matched = True

    for san in cert_sans:
        if san == server_cn:
            matched = True
            break
        if san.startswith("*."):
            wildcard_domain = san[2:]
            server_domain = server_cn.split(".", 1)[-1] if "." in server_cn else ""
            if server_domain == wildcard_domain:
                matched = True
                break

    if not matched:
        logger.error(f"OAuth2 TLS certificate does not cover server CN: {server_cn}")
        logger.error(f"  Certificate CN: {cert_cn}")
        logger.error(f"  Certificate SANs: {', '.join(cert_sans)}")
        logger.error("TLS certificate/server CN mismatch")
        sys.exit(1)

    result = run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-checkend", "0"],
        check=False,
        capture=True,
    )
    if result.returncode != 0:
        logger.error(f"OAuth2 TLS certificate has expired: {cert_path}")
        sys.exit(1)

    # Warn if expiring within 30 days
    result = run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-checkend", "2592000"],
        check=False,
        capture=True,
    )
    if result.returncode != 0:
        logger.warning("OAuth2 TLS certificate expires within 30 days")

    logger.info(f"  TLS certificate validated for {server_cn}")


def _groups(cfg) -> list[str]:
    """Return the groups a login must be in one of, where none means any login."""
    names = cfg.oauth2_validate_groups.split(",")
    return [name.strip() for name in names if name.strip()]


def _report_login_gates(cfg) -> None:
    """Log the login rule, and warn for each gate that is off."""
    if not _groups(cfg):
        logger.warning(
            "OIDC group gate is off (oauth2_validate_groups is empty): any user"
            f" {cfg.oauth2_issuer} signs in can connect with a valid client"
            " certificate"
        )
    if cfg.oauth2_validate_expression.strip():
        logger.info(f"  Login rule: {cfg.oauth2_validate_expression.strip()}")
    else:
        logger.warning(
            "OIDC login rule is off (oauth2_validate_expression is empty): a"
            " signed-in user can connect with another user's client certificate"
        )


def setup_oauth2(cfg, run_dir: Path = RUN_DIR) -> None:
    """Configure OAuth2/OIDC authentication."""
    # An earlier run's socket would pass for one this run is about to make, and a
    # pass-through left behind is preferred even with OIDC off.
    for listener in ("udp", "https", "tcp"):
        own = run_dir / f"management-{listener}.sock"
        own.unlink(missing_ok=True)
        relay_socket(own).unlink(missing_ok=True)

    if not cfg.any_oauth2:
        logger.info(
            "OIDC SSO disabled on all listeners (certificate-only authentication)"
        )
        return

    logger.info("Configuring OIDC SSO...")
    logger.info("Per-listener OAuth2 status:")
    logger.info(f"  UDP:   {cfg.oauth2_udp_enabled}")
    logger.info(f"  HTTPS: {cfg.oauth2_https_enabled}")
    logger.info(f"  TCP:   {cfg.oauth2_tcp_enabled}")

    validate_oauth2_tls_cert(cfg.oauth2_tls_cert, cfg.server_cn)

    http_secret = cfg.oauth2_http_secret
    if not http_secret:
        logger.warning("CULVERT_OAUTH2_HTTP_SECRET not set, generating random secret")
        http_secret = secrets.token_hex(16)

    logger.info(f"  Issuer: {cfg.oauth2_issuer}")
    logger.info(f"  Client ID: {cfg.oauth2_client_id[:8]}...")
    logger.info(f"  TLS Cert: {cfg.oauth2_tls_cert}")
    _report_login_gates(cfg)

    mgmt_password = secrets.token_hex(16)
    write_secret("/etc/vpn/management.pwd", mgmt_password)

    Path("/etc/openvpn-auth-oauth2").mkdir(exist_ok=True)

    signing_in = [each for each in openvpn_listeners(cfg) if each.oauth2]
    logger.info("Generating OAuth2 configs for enabled listeners:")

    for listener in openvpn_listeners(cfg):
        if listener.oauth2:
            _generate_oauth2_config(
                cfg,
                listener.name,
                listener.oauth2_port,
                f"/run/vpn/management-{listener.name}.sock",
                http_secret,
                mgmt_password,
            )
        elif listener.enabled:
            logger.info(f"  {listener.label}: cert-only (OAuth2 disabled)")

    logger.info(f"OAuth2 instances configured: {len(signing_in)}")

    _configure_oauth2_management(cfg, mgmt_password)

    logger.info("OIDC SSO configured (multi-instance: one OAuth2 per listener)")
    logger.info("Required OIDC redirect URLs:")
    for listener in signing_in:
        logger.info(
            f"  - https://{cfg.server_cn}:{listener.oauth2_port}/oauth2/callback"
        )


def _oauth2_config(
    cfg,
    port: int,
    socket: str,
    http_secret: str,
    mgmt_password: str,
) -> dict:
    """Build one listener's openvpn-auth-oauth2 config.

    openvpn-auth-oauth2 2.x exits at startup on any key its schema does not
    know, so every key here must exist in the release the Dockerfile pins.
    """
    http_section: dict = {
        "listen": f":{port}",
        "secret": http_secret,
        "baseurl": f"https://{cfg.server_cn}:{port}",
        "tls": True,
        "cert": cfg.oauth2_tls_cert,
        "key": cfg.oauth2_tls_key,
        "assets-path": cfg.oauth2_assets_path,
    }
    if cfg.oauth2_template:
        http_section["template"] = cfg.oauth2_template
    if cfg.oauth2_check_ipaddr:
        http_section["check"] = {"ipaddr": True}

    oauth2_section: dict = {
        "issuer": cfg.oauth2_issuer,
        "client": {
            "id": cfg.oauth2_client_id,
            "secret": cfg.oauth2_client_secret,
        },
        "scopes": [s.strip() for s in cfg.oauth2_scopes.split(",") if s.strip()],
    }
    validate: dict = {}
    if groups := _groups(cfg):
        validate["groups"] = groups
    if cfg.oauth2_validate_expression.strip():
        validate["expression"] = cfg.oauth2_validate_expression.strip()
    if validate:
        oauth2_section["validate"] = validate

    return {
        "http": http_section,
        "oauth2": oauth2_section,
        # The helper holds the only management connection OpenVPN serves, so
        # culvert ends a revoked session through this pass-through.
        "openvpn": {
            "addr": f"unix://{socket}",
            "password": mgmt_password,
            "pass-through": {
                "enabled": True,
                "address": f"unix://{relay_socket(Path(socket))}",
                "password": mgmt_password,
                "socket-mode": "0600",
            },
        },
        "log": {"level": "info"},
    }


def _generate_oauth2_config(
    cfg,
    name: str,
    port: int,
    socket: str,
    http_secret: str,
    mgmt_password: str,
) -> None:
    """Generate OAuth2 config for a listener.

    Serialised with yaml.safe_dump: secrets and issuer URLs are
    operator-supplied, so hand-rolled f-string YAML would break (or
    inject keys) on quotes and newlines.
    """
    config = _oauth2_config(cfg, port, socket, http_secret, mgmt_password)
    config_path = Path(f"/etc/openvpn-auth-oauth2/config-{name}.yaml")
    write_secret(config_path, yaml.safe_dump(config, sort_keys=False))
    logger.info(f"  {name}: port {port} -> {socket}")


def _configure_oauth2_management(cfg, mgmt_password: str) -> None:
    """Configure management interface for OAuth2-enabled listeners."""
    mgmt_block = """
#===============================================================================
# Management Interface (for openvpn-auth-oauth2 OIDC)
#===============================================================================
management {socket} unix /etc/vpn/management.pwd
management-client-auth
auth-user-pass-optional
"""

    def update_config(conf_path: Path, socket: str) -> None:
        if not conf_path.exists():
            return
        content = conf_path.read_text()
        lines = []
        for line in content.split("\n"):
            if not line.startswith(
                (
                    "management ",
                    "management-hold",
                    "management-client-auth",
                    "auth-user-pass-optional",
                )
            ):
                lines.append(line)
        content = "\n".join(lines)
        content += mgmt_block.format(socket=socket)
        conf_path.write_text(content)

    for listener in openvpn_listeners(cfg):
        if listener.oauth2:
            update_config(listener.conf, f"/run/vpn/management-{listener.name}.sock")
            logger.info(f"{listener.label} management interface configured")


def start_oauth2(cfg, proc_manager) -> None:
    """Start openvpn-auth-oauth2 instances under ProcessManager supervision.

    Each instance is tracked so it is terminated on shutdown, rather than
    being shell-backgrounded and orphaned. Call it after the OpenVPN listeners
    are launched: an instance dials its management socket once and exits when
    it is not there.
    """
    if not cfg.any_oauth2:
        return

    logger.info("Starting openvpn-auth-oauth2 instances...")
    Path("/run/vpn").mkdir(exist_ok=True)

    started = 0
    for listener in openvpn_listeners(cfg):
        name, port = listener.name, listener.oauth2_port
        config_path = Path(f"/etc/openvpn-auth-oauth2/config-{name}.yaml")
        # Both flags, so a config left in a volume can't bring a listener back.
        if listener.oauth2 and config_path.exists():
            socket = Path(f"/run/vpn/management-{name}.sock")
            if not _appears(socket, MANAGEMENT_SOCKET_SECONDS):
                logger.error(f"oauth2-{name} not started, no socket at {socket}")
                proc_manager.failed_starts[f"oauth2-{name}"] = "no management socket"
                continue
            proc_manager.start(
                f"oauth2-{name}",
                ["openvpn-auth-oauth2", "--config", str(config_path)],
                daemon=True,
            )
            logger.info(f"  oauth2-{name} started (port {port})")
            started += 1

    logger.info(f"openvpn-auth-oauth2: {started} instance(s) started")
