#!/usr/bin/env python3
#  Project:      culvert
#  File:         entrypoint.py
#  Purpose:      Container entrypoint - thin orchestrator delegating to lib/ modules
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Culvert container entrypoint.

Thin orchestrator that delegates to focused modules under lib/.
Handles container initialisation, PKI setup, and VPN server management.

Environment Variables:
    .env.example lists the configuration options.
"""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import scalo.logger
from lib.config import Config
from lib.download import start_client_download_server
from lib.health import mark_serving, set_children, set_protocol, start_observability
from lib.management import RevocationCheck
from lib.metrics import init_metrics, use_rendered_status_files
from lib.network import (
    setup_forward_guards,
    setup_handshake_guard,
    setup_network,
    setup_routing_control,
)
from lib.oauth2 import setup_oauth2
from lib.openvpn import (
    auto_generate_clients,
    configure_servers,
    start_server,
)
from lib.pki import crl_source, ensure_crl_readable, init_pki, start_crl_refresh
from lib.process import (
    ProcessManager,
    clear_openvpn_status,
    setup_directories,
    setup_log_rotation,
    setup_scripts,
    start_log_rotation,
)
from lib.stunnel import configure_stunnel
from lib.wg_shared import start_peer_refresh
from lib.wireguard import (
    remove_leftover_interface,
    remove_marked_interface,
    setup_wireguard,
    start_wg_connection_monitor,
    start_wireguard,
)
from lib.wstunnel import start_wstunnel
from scalo.logger import logger


def run_server(cfg: Config) -> None:
    """Run the VPN server (main command)."""
    proc_manager = ProcessManager()
    proc_manager.config = cfg
    set_children(proc_manager)

    # Infrastructure setup
    setup_directories(cfg)
    start_log_rotation(*setup_log_rotation(cfg))
    setup_network(cfg)
    setup_routing_control(cfg)
    # LAST of the three: it inserts at FORWARD position 1, and it has to sit
    # above routing control's chain so a client cannot reach link-local through
    # an ACCEPT there.
    setup_forward_guards(cfg)

    # OpenVPN setup
    if cfg.protocol in ("openvpn", "both"):
        init_pki(cfg)
        ensure_crl_readable(cfg)
        configure_stunnel(cfg)
        configure_servers(cfg)
        setup_scripts(cfg)
        auto_generate_clients(cfg)
        setup_oauth2(cfg)

    # Before any listener starts, so an earlier run's sessions count nowhere.
    # With no OpenVPN listener there is no status file to count.
    use_rendered_status_files(cfg)
    clear_openvpn_status()

    # WireGuard setup
    live = None
    if cfg.protocol in ("wireguard", "both"):
        live = setup_wireguard(cfg)
        # Before the interface is up, so no handshake start gets out first.
        setup_handshake_guard(cfg)
        start_wireguard(cfg)
        if live is not None:
            start_peer_refresh(cfg, proc_manager, live)
        start_wstunnel(cfg, proc_manager)
        start_wg_connection_monitor(cfg)

    # Observability: health always served; /metrics only when enabled
    set_protocol(cfg.protocol)

    metrics = None
    if cfg.metrics_enabled:
        # max_clients is resolved to an int in Config.__post_init__.
        if cfg.max_clients is None:
            raise RuntimeError("max_clients unresolved after Config.__post_init__")
        metrics = init_metrics(
            cfg.max_clients,
            cfg.protocol,
            otel_enabled=cfg.otel_enabled,
            otel_endpoint=cfg.otel_endpoint,
            otel_protocol=cfg.otel_protocol,
            otel_tls_profile=cfg.otel_tls_profile,
            pki_dir=str(cfg.pki_dir),
            crl_source=crl_source(cfg),
            child_restarts=proc_manager.restarts,
            wg_identity=live,
            capacity=cfg.client_capacity,
        )
    start_observability(cfg.metrics_addr, metrics)

    if cfg.protocol in ("openvpn", "both"):
        # Set whether or not the loop runs: a SIGHUP from update-crl asks too.
        proc_manager.end_revoked = RevocationCheck(cfg, proc_manager)
        # Both PKI modes need this. External mode re-fetches rather than
        # regenerating, since the CA key that signs a CRL lives upstream.
        start_crl_refresh(
            cfg, proc_manager, cfg.crl_refresh_hours, cfg.crl_poll_seconds
        )

    if cfg.client_download_enabled:
        clients_dir = Path("/etc/vpn/clients")
        start_client_download_server(
            cfg.client_download_port,
            clients_dir,
            auth_token=cfg.client_download_token,
            bind=cfg.client_download_bind,
            tls_cert=cfg.client_download_tls_cert,
            tls_key=cfg.client_download_tls_key,
        )

    # Start VPN processes, then supervise them (blocks). start_server flips
    # started/ready once its listeners are launched. In WireGuard-only mode the
    # kernel interface is up at this point, so flip here.
    if cfg.protocol in ("openvpn", "both"):
        start_server(cfg, proc_manager)
    else:
        logger.info("WireGuard-only mode")
        mark_serving(proc_manager)
        proc_manager.supervise()


def main() -> None:
    """Dispatch the container command: server, PKI init, client tools or a probe."""
    parser = argparse.ArgumentParser(description="Culvert entrypoint")
    parser.add_argument(
        "command",
        nargs="?",
        default="server",
        choices=[
            "server",
            "init-pki-only",
            "generate-client",
            "revoke-client",
            "update-crl",
            "healthcheck",
            "shell",
        ],
        help="Command to run",
    )
    parser.add_argument("args", nargs="*", help="Command arguments")

    # A tool parses its own flags, which this parser would reject.
    command, *rest = sys.argv[1:] or ["server"]
    if command in ("generate-client", "revoke-client", "update-crl"):
        tool = f"/usr/local/bin/{command}"
        os.execvp(tool, [tool, *rest])
        return

    args = parser.parse_args()

    if args.command == "server":
        # Before anything that can fail, so a failed start serves no old peer.
        remove_marked_interface()

    # Healthcheck runs without config loading (lightweight probe)
    if args.command == "healthcheck":
        import http.client

        try:
            # Probe the observability port (health + metrics share it). Host
            # and port go to HTTPConnection separately, so no env value can
            # redirect the probe off localhost. A non-numeric port fails it.
            addr = os.environ.get("CULVERT_METRICS_ADDR", "0.0.0.0:9090")
            health_port = int(addr.rsplit(":", 1)[-1]) if ":" in addr else 9090
            conn = http.client.HTTPConnection("localhost", health_port, timeout=3)
            conn.request("GET", "/livez")
            sys.exit(0 if conn.getresponse().status == 200 else 1)
        except Exception:
            sys.exit(1)

    # The healthcheck above logs nothing and runs every few seconds, so it skips this.
    # culvert emits no spans, so no OTLP span exporter is started.
    scalo.logger.setup(otel_tracing=False)

    # Load and validate configuration
    cfg = Config.from_settings()

    if args.command == "server":
        # A wg0 with no mark takes the settings to identify.
        remove_leftover_interface(cfg)
        cfg.validate()
        run_server(cfg)

    elif args.command == "init-pki-only":
        # A mistyped PKI mode would otherwise mint a CA of its own.
        cfg.validate_pki()
        setup_directories(cfg)
        init_pki(cfg)
        logger.info("PKI initialized. Exiting.")

    elif args.command == "shell":
        os.execvp("/bin/bash", ["/bin/bash"])


if __name__ == "__main__":
    main()
