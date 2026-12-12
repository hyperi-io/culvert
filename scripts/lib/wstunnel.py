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

import subprocess

from scalo.logger import logger


def _build_wstunnel_command(cfg) -> list[str]:
    """Build the wstunnel server command for WireGuard over HTTPS.

    Serves WSS on the HTTPS-tunnel port and restricts forwarding to the local
    WireGuard listener, so the tunnel can only reach wg, not arbitrary hosts.
    With path prefixes set, an upgrade request carrying none of them is refused.
    """
    cmd = [
        "wstunnel",
        "server",
        f"wss://0.0.0.0:{cfg.wg_https_tunnel_port}",
        "--restrict-to",
        f"127.0.0.1:{cfg.wg_port}",
        "--tls-certificate",
        cfg.stunnel_cert,
        "--tls-private-key",
        cfg.stunnel_key,
    ]
    for prefix in cfg.wg_https_tunnel_path_prefixes:
        cmd += ["--restrict-http-upgrade-path-prefix", prefix]
    return cmd


def start_wstunnel(cfg, proc_manager) -> subprocess.Popen | None:
    """Start the wstunnel server for WireGuard over HTTPS.

    Runs under ProcessManager supervision (daemon mode), which also routes
    its output to a log file instead of an undrained PIPE.
    """
    if not cfg.wg_https_tunnel_enabled:
        return None

    logger.info(f"Starting WireGuard-over-HTTPS on port {cfg.wg_https_tunnel_port}")
    return proc_manager.start(
        "wstunnel",
        _build_wstunnel_command(cfg),
        daemon=True,
        secrets=frozenset(cfg.wg_https_tunnel_path_prefixes),
    )
