#  Project:      culvert
#  File:         wstunnel.py
#  Purpose:      wstunnel server startup for WireGuard over HTTPS
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""WireGuard over HTTPS for culvert, via wstunnel.

Carries the WireGuard UDP tunnel inside WebSocket/TLS on port 4443, so it
travels as an ordinary HTTPS session. That is what gets a tunnel out of a
network which only permits web traffic - tight corporate egress, hotel and
conference wifi, captive portals, or one that blocks VPN protocols outright.
"""

import re
import subprocess
from pathlib import Path

from scalo.logger import logger

from lib.process import write_secret


def _restrictions(cfg) -> str:
    """Return wstunnel's restriction file: who may upgrade, and where to.

    One rule for each path prefix, or one that matches any request when none is
    set. Each forwards to the local WireGuard listener and nowhere else.
    """
    matches = [
        f"!PathPrefix '^{re.escape(prefix)}$'"
        for prefix in cfg.wg_https_tunnel_path_prefixes
    ] or ["!Any"]
    rules = "".join(
        f"  - name: rule-{number}\n"
        f"    match:\n      - {match}\n"
        f"    allow:\n      - !Tunnel\n"
        f"        port: ['{cfg.wg_port}']\n"
        "        host: '^$'\n"
        "        cidr: [127.0.0.1/32]\n"
        for number, match in enumerate(matches)
    )
    return f"restrictions:\n{rules}"


def _build_wstunnel_command(cfg) -> list[str]:
    """Build the wstunnel server command for WireGuard over HTTPS.

    The restrictions go in a file only this user reads, because a path prefix on
    the command line shows in the process list.
    """
    run_dir = getattr(cfg, "run_dir", Path("/run/vpn"))
    restrictions = run_dir / "wstunnel-restrictions.yaml"
    write_secret(restrictions, _restrictions(cfg))
    return [
        "wstunnel",
        "server",
        f"wss://0.0.0.0:{cfg.wg_https_tunnel_port}",
        "--restrict-config",
        str(restrictions),
        "--tls-certificate",
        cfg.stunnel_cert,
        "--tls-private-key",
        cfg.stunnel_key,
    ]


def start_wstunnel(cfg, proc_manager) -> subprocess.Popen | None:
    """Start the wstunnel server for WireGuard over HTTPS.

    Runs under ProcessManager supervision (daemon mode), which also routes
    its output to a log file instead of an undrained PIPE.
    """
    if not cfg.wg_https_tunnel_enabled:
        return None

    logger.info(f"Starting WireGuard-over-HTTPS on port {cfg.wg_https_tunnel_port}")
    return proc_manager.start("wstunnel", _build_wstunnel_command(cfg), daemon=True)
