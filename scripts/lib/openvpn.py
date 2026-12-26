#  Project:      culvert
#  File:         openvpn.py
#  Purpose:      OpenVPN config generation, server startup, client auto-gen
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""OpenVPN server configuration and lifecycle management.

Generates server configs from templates, starts OpenVPN processes,
and handles auto-generation of client configs.
"""

import ipaddress
import json
import re
import subprocess
import sys
import tempfile
from functools import partial
from pathlib import Path

from scalo.logger import logger

from lib.config import Listener, openvpn_listeners
from lib.management import SERIALS_DIR
from lib.oauth2 import start_oauth2
from lib.pki import checks_crl, migrate_client_tc_keys
from lib.process import run, write_file_atomic

# Each listener's template names its own log file (openvpn.log, openvpn-tcp.log,
# openvpn-https.log), so the log-mode rewrite matches the directive rather than
# any one path.
_LOG_APPEND = re.compile(r"^log-append\s+(\S+)\s*$", re.MULTILINE)


def generate_config(template_path: Path, output_path: Path, variables: dict) -> None:
    """Generate config from template using simple variable substitution."""
    if not template_path.exists():
        logger.warning(f"Template not found: {template_path}")
        return

    content = template_path.read_text()

    for name, value in variables.items():
        content = content.replace(f"${{{name}}}", str(value))

    output_path.write_text(content)


def _duplicate_cn_directive(cfg) -> str:
    """Render the duplicate-cn line, or a marker saying why it is absent.

    Without duplicate-cn OpenVPN evicts the existing session when a second one
    presents the same CN, so this is what makes a client credential shareable.
    A comment rather than an empty string keeps the reason visible in the
    generated config an operator actually reads.
    """
    if cfg.allow_shared_clients:
        return "duplicate-cn"
    return "# duplicate-cn omitted: CULVERT_ALLOW_SHARED_CLIENTS=false"


def _crl_verify_directive(cfg) -> str:
    """Render the crl-verify line, or a marker saying why it is absent.

    OpenVPN refuses to start when the file it names is missing.
    """
    if checks_crl(cfg):
        return f"crl-verify {cfg.pki_dir}/crl.pem"
    return "# crl-verify omitted: external PKI supplied no CRL"


def _common_variables(cfg) -> dict:
    """Build common template variables from config."""
    return {
        "OPENVPN_DATA_CIPHERS": cfg.data_ciphers,
        "OPENVPN_SNDBUF": cfg.sndbuf,
        "OPENVPN_RCVBUF": cfg.rcvbuf,
        "OPENVPN_TUN_MTU": cfg.tun_mtu,
        "OPENVPN_MSSFIX": cfg.mssfix,
        "OPENVPN_KEEPALIVE_PING": cfg.keepalive_ping,
        "OPENVPN_KEEPALIVE_TIMEOUT": cfg.keepalive_timeout,
        "OPENVPN_DNS1": cfg.dns1,
        "OPENVPN_DNS2": cfg.dns2,
        "OPENVPN_MAX_CLIENTS": cfg.max_clients,
        "OPENVPN_DUPLICATE_CN": _duplicate_cn_directive(cfg),
        "OPENVPN_CRL_VERIFY": _crl_verify_directive(cfg),
        "OPENVPN_RENEG_SEC": cfg.reneg_sec,
        "OPENVPN_VERB": cfg.verb,
        "OPENVPN_MUTE": cfg.mute,
    }


def _apply_log_mode(content: str, cfg, listener: str = "") -> str:
    """Point a listener's OpenVPN log at stdout, a file, or both.

    Every listener writes to its own log file, so the rewrite matches whatever
    ``log-append`` line the template carries rather than one hardcoded path. Done
    per listener because a stdout-only deployment that still sent the TCP and
    HTTPS listeners to a file would hide their failures completely: the file is
    inside a container nobody can reach once it has exited.

    Args:
        content: Rendered server config.
        cfg: Runtime config carrying ``log_mode`` and ``log_dir``.
        listener: Name for the log line ("" for the default UDP listener).

    Returns:
        The config with its logging destination applied.

    """
    prefix = f"{listener}: " if listener else ""
    match = _LOG_APPEND.search(content)

    if cfg.log_mode in ("stdout", "both"):
        # OpenVPN writes to one place, so the supervisor takes its stdout and
        # writes any file.
        content = _LOG_APPEND.sub("# log-append disabled", content)
        logger.info(f"{prefix}Logging mode: {cfg.log_mode}")
    else:
        target = match.group(1) if match else f"{cfg.log_dir}/openvpn.log"
        logger.info(f"{prefix}Logging mode: file ({target})")

    return content


def _apply_common_options(content: str, cfg, listener: str = "") -> str:
    """Apply DNS domain, push routes, and full tunnel to config content."""
    prefix = f"{listener}: " if listener else ""

    if cfg.dns_domain:
        content += f'push "dhcp-option DOMAIN {cfg.dns_domain}"\n'
        logger.info(f"{prefix}Pushing DNS domain: {cfg.dns_domain}")

    if cfg.push_routes:
        for route in cfg.push_routes.split(","):
            route = route.strip()
            try:
                # A bare address is a /32, as validate_cidr_routes accepts it.
                net = ipaddress.IPv4Network(route, strict=False)
            except ValueError:
                continue
            content += f'push "route {net.network_address} {net.netmask}"\n'
            logger.info(f"{prefix}Pushing route: {route}")

    if cfg.full_tunnel:
        # The tunnels carry IPv4 only, so route IPv6 in and refuse it there.
        # redirect-gateway ipv6 adds no route without ifconfig-ipv6, which kills
        # a client with IPv6 disabled.
        content += 'push "redirect-gateway def1 bypass-dhcp"\n'
        content += 'push "route-ipv6 2000::/3"\n'
        content += 'push "block-ipv6"\n'
        if listener:
            logger.info(f"{prefix}Full tunnel mode enabled")

    return content


def configure_server(cfg, listener: Listener) -> None:
    """Render one listener's server config from its template."""
    label = listener.label
    if not listener.enabled:
        logger.info(f"{label} listener disabled")
        return

    logger.info(f"Configuring OpenVPN {label} server (port {listener.port})...")

    template = listener.conf.parent / listener.template
    if not template.exists():
        logger.warning(f"{label} server template not found, skipping")
        return

    variables = {
        f"OPENVPN_{label}_NETWORK": listener.network,
        f"OPENVPN_{label}_NETMASK": listener.netmask,
        listener.port_variable: listener.port,
        **_common_variables(cfg),
    }

    # Create the temp file beside the destination so the final rename stays on
    # one filesystem (Path.rename cannot cross mounts; /tmp may be a tmpfs).
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".conf", delete=False, dir=listener.conf.parent
    ) as f:
        tmp_path = Path(f.name)

    try:
        generate_config(template, tmp_path, variables)

        content = tmp_path.read_text()
        content = _apply_log_mode(content, cfg, label)
        content = _apply_common_options(content, cfg, label)

        tmp_path.write_text(content)
        tmp_path.rename(listener.conf)
        logger.info(f"{label} server configured on port {listener.port}")
    finally:
        if tmp_path.exists():
            tmp_path.unlink()


def configure_servers(cfg) -> None:
    """Render the server config of every enabled listener."""
    for listener in openvpn_listeners(cfg):
        configure_server(cfg, listener)


def start_server(cfg, proc_manager) -> None:
    """Start OpenVPN servers with proper process management."""
    logger.info("Starting OpenVPN server...")
    logger.info(f"  PKI Mode: {cfg.pki_mode}")
    udp, https, tcp = openvpn_listeners(cfg)
    for each in (udp, https, tcp):
        logger.info(
            f"  {each.label + ':':<6} {'ENABLED' if each.enabled else 'disabled'}"
            f" (port {each.public_port}, network {each.network}/{each.netmask})"
        )

    if cfg.any_oauth2:
        logger.info("  Authentication: Certificate + OIDC SSO")
    else:
        logger.info("  Authentication: Certificate only")

    # Create run directory
    Path("/run/vpn").mkdir(exist_ok=True)
    # record-serial runs as nobody: it may create files here and not list them.
    SERIALS_DIR.mkdir(exist_ok=True)
    SERIALS_DIR.chmod(0o1733)

    # stunnel terminates TLS in front of the HTTPS listener.
    if https.enabled:
        if cfg.stunnel_conf.exists():
            proc_manager.start(
                "stunnel",
                ["stunnel", str(cfg.stunnel_conf)],
                daemon=True,
            )
            logger.info(
                f"stunnel started: TLS:{cfg.https_port}"
                f" -> localhost:{cfg.https_internal_port}"
            )
        else:
            logger.error("stunnel config not found, so the HTTPS listener cannot work")
            proc_manager.failed_starts["stunnel"] = "config not found"

    for each in (https, tcp, udp):
        if each.enabled:
            proc_manager.start(
                f"openvpn-{each.name}",
                ["openvpn", "--config", str(each.conf)],
                # In file mode the UDP listener keeps this process's stdout.
                daemon=each is not udp,
                log_file="openvpn.log" if each is udp else "",
                on_kill=partial(remove_dco_leftover, each.device),
            )

    # Listeners are all launched: flip started/ready only now, so the
    # liveness pgrep check and /readyz cannot report a server that has
    # not spawned its OpenVPN processes yet.
    from lib.health import mark_serving

    start_oauth2(cfg, proc_manager)
    mark_serving(proc_manager)
    proc_manager.supervise()


CLIENTS_DIR = Path("/etc/vpn/clients")


def remove_dco_leftover(device: str) -> None:
    """Delete the data channel offload device a killed listener left behind.

    The kernel keeps it, and the next listener takes it over and exits on its
    first client.
    """
    shown = run(
        ["ip", "-j", "-d", "link", "show", "dev", device], check=False, capture=True
    )
    if shown.returncode != 0:
        return
    kind = json.loads(shown.stdout)[0].get("linkinfo", {}).get("info_kind")
    if kind not in ("ovpn", "ovpn-dco"):
        return
    removed = run(["ip", "link", "del", "dev", device], check=False, capture=True)
    if removed.returncode != 0:
        logger.error(f"Could not remove {device}: {removed.stderr.strip()}")
    else:
        logger.info(f"Removed {device}, left by the killed listener")


def _generate_client(args: list[str]) -> subprocess.CompletedProcess:
    """Run generate-client, passing what it logged on to this server's log."""
    command = ["/usr/local/bin/generate-client", *args]
    result = run(command, check=False, capture=True)
    sys.stderr.write(result.stderr or "")
    return result


def auto_generate_clients(cfg) -> None:
    """Generate client configs if clients directory is mounted."""
    clients_dir = CLIENTS_DIR
    migrate_client_tc_keys(cfg.pki_dir)
    client_name = cfg.server_cn.replace(".", "-")

    if not clients_dir.exists():
        logger.info("Clients directory not mounted, skipping auto-generation")
        return

    logger.info("Checking client configs...")

    cert_path = cfg.pki_dir / "issued" / f"{client_name}.crt"
    cert_exists = cert_path.exists()
    # External PKI keeps the CA key elsewhere, so nothing here can sign one.
    if cfg.pki_mode == "external" and not cert_exists:
        logger.info(
            f"No certificate for {client_name}, so no client config is generated"
        )
        return

    with tempfile.TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)

        # Only generate for the enabled protocol(s) - the default "all"
        # would drop WireGuard key state into the PKI dir on
        # OpenVPN-only deployments.
        proto_arg = "all" if cfg.protocol == "both" else cfg.protocol
        # WireGuard clients of a shared key live in the peers file alone.
        if proto_arg == "all" and cfg.wg_shared_identity:
            proto_arg = "openvpn"
        generate_args = ["--output", str(temp_path), "--protocol", proto_arg]
        if cert_exists:
            generate_args.append("--config-only")

        result = _generate_client(generate_args)

        if result.returncode != 0:
            logger.warning("Failed to generate client configs")
            return

        # A zip is rebuilt on every run, so it follows a change and never causes one.
        regenerated = sorted(p for p in temp_path.rglob("*") if p.is_file())
        compared = [p for p in regenerated if p.suffix != ".zip"]
        any_changed = False

        for temp_file in compared:
            rel = temp_file.relative_to(temp_path)
            existing_file = clients_dir / rel

            if existing_file.exists():
                temp_content = _strip_timestamps(
                    temp_file.read_text(encoding="utf-8", errors="replace")
                )
                existing_content = _strip_timestamps(
                    existing_file.read_text(encoding="utf-8", errors="replace")
                )

                if temp_content != existing_content:
                    any_changed = True
                    logger.info(f"  {rel}: content changed, updating")
            else:
                any_changed = True
                logger.info(f"  {rel}: new file")

        if any_changed:
            for temp_file in regenerated:
                # Configs embed the client private key - 0600 from creation.
                target = clients_dir / temp_file.relative_to(temp_path)
                target.parent.mkdir(parents=True, exist_ok=True)
                write_file_atomic(target, temp_file.read_bytes(), 0o600)
            logger.info(f"Client configs updated ({len(regenerated)} files)")
        else:
            logger.info(f"Client configs unchanged ({len(compared)} files checked)")


def _strip_timestamps(content: str) -> str:
    """Strip timestamp comments from config content for comparison."""
    lines = []
    for line in content.split("\n"):
        if re.search(r"^#.*\d{4}-\d{2}-\d{2}", line):
            continue
        if line.startswith("# Generated:"):
            continue
        if re.match(r"^# Culvert.*\d", line):
            continue
        lines.append(line)
    return "\n".join(lines)
