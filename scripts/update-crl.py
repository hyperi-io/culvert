#!/usr/bin/env python3
#  Project:      culvert
#  File:         update-crl.py
#  Purpose:      Update certificate revocation list
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Refresh the Certificate Revocation List now, rather than at the next refresh.

Local PKI regenerates the CRL from its CA. External PKI has no CA key here, so
it re-fetches the CRL from CULVERT_SECRETS_CRL_PATH, as the server's refresh
loop does.

Usage: update-crl
"""

import os
import signal
import sys
from pathlib import Path

# Allow importing lib/ modules from scripts directory (container and dev paths)
for _scripts_path in ["/etc/vpn/scripts", str(Path(__file__).parent)]:
    if _scripts_path not in sys.path:
        sys.path.insert(0, _scripts_path)

import scalo.logger  # noqa: E402
from lib.config import Config  # noqa: E402
from lib.pki import (  # noqa: E402
    WAIVER_KEEPS_LIST,
    crl_next_update_time,
    crl_refresher,
    revoked_serials,
)
from scalo.logger import logger  # noqa: E402

# ===============================================================================
# Configuration
# ===============================================================================

PKI_DIR = Path("/etc/vpn/pki")

# The container's PID 1 is the server, whose SIGHUP handler re-checks the CRL.
SERVER_PID = 1


# ===============================================================================
# CRL Functions
# ===============================================================================


def get_crl_expiry() -> str:
    """Get CRL expiry date."""
    if not (PKI_DIR / "crl.pem").exists():
        return "N/A"
    due = crl_next_update_time(PKI_DIR)
    # The form openssl prints, which pads a one-digit day with a space.
    return f"{due:%b} {due.day:2} {due:%H:%M:%S %Y} GMT" if due else "unknown"


def reload_server(pid: int | None = None, proc: Path = Path("/proc")) -> bool:
    """SIGHUP the culvert server at pid, so sessions on newly revoked certs end.

    OpenVPN checks the CRL at the next handshake, so a session already up runs
    on until it renegotiates. The server ends those on a revoked certificate and
    leaves the rest up. Returns False when pid is not the culvert server.
    """
    pid = SERVER_PID if pid is None else pid
    try:
        cmdline = (proc / str(pid) / "cmdline").read_bytes()
    except OSError:
        return False
    argv = [arg for arg in cmdline.split(b"\0") if arg]
    script = [i for i, arg in enumerate(argv) if arg.endswith(b"entrypoint.py")]
    # With no command the entrypoint runs the server.
    if not script or argv[script[0] + 1 :][:1] not in ([], [b"server"]):
        return False
    try:
        os.kill(pid, signal.SIGHUP)
    except OSError:
        return False
    return True


def update_crl(cfg) -> None:
    """Refresh the CRL the way cfg's PKI mode allows, then report its expiry."""
    refresher = crl_refresher(cfg)
    if refresher is None:
        # No refresher with a path set means the path is the waiver.
        if cfg.secrets_crl_path:
            listed = (cfg.pki_dir / "crl.pem").exists()
            logger.error(
                "CULVERT_SECRETS_CRL_PATH is none, so there is nothing to fetch."
                f" {WAIVER_KEEPS_LIST if listed else 'No CRL is checked.'}"
            )
        else:
            logger.error(
                "CULVERT_PKI_MODE=external with no CULVERT_SECRETS_CRL_PATH, so there"
                " is no CRL to fetch. Set it to where your CA publishes the CRL."
            )
        sys.exit(1)
    refresh, how = refresher
    logger.debug(f"Updating CRL, {how}...")

    before = revoked_serials(cfg.pki_dir) or frozenset()
    # The library logs why a refresh failed.
    if not refresh(cfg):
        sys.exit(1)

    newly = (revoked_serials(cfg.pki_dir) or frozenset()) - before
    if newly:
        if reload_server():
            logger.info(
                "CRL revokes new certificates, told the server", count=len(newly)
            )
        else:
            logger.warning(
                "CRL revokes new certificates, and no culvert server at PID 1 could"
                " be told. Their sessions last until they renegotiate.",
                count=len(newly),
            )

    crl_path = PKI_DIR / "crl.pem"
    expiry = get_crl_expiry()

    logger.info("CRL updated successfully", path=str(crl_path), expiry=expiry)
    print(f"CRL updated: {crl_path}, expires {expiry}")


# ===============================================================================
# Main
# ===============================================================================


def main() -> None:
    """Refresh the CRL from the local CA or the external provider."""
    # culvert emits no spans, so no OTLP span exporter is started.
    scalo.logger.setup(otel_tracing=False)

    if not PKI_DIR.exists():
        logger.error("PKI directory not found. Initialize PKI first.")
        sys.exit(1)

    if not (PKI_DIR / "ca.crt").exists():
        logger.error("CA certificate not found. Initialize PKI first.")
        sys.exit(1)

    cfg = Config.from_settings()
    cfg.pki_dir = PKI_DIR
    update_crl(cfg)


if __name__ == "__main__":
    main()
