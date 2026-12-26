#  Project:      culvert
#  File:         stunnel.py
#  Purpose:      stunnel TLS wrapper so OpenVPN can travel over a web port
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""stunnel configuration for culvert.

Generates the stunnel config that terminates TLS on the HTTPS port and
forwards to OpenVPN on an internal localhost port, so the VPN travels as an
ordinary HTTPS session and gets out of networks that only permit web traffic.
"""

import re
from pathlib import Path

from scalo.logger import logger

from lib.openvpn import generate_config


def _drop_log_file(conf: Path, template: Path) -> None:
    """Take `output` out of a rendered config, as an operator's template can set it.

    stunnel drops to nobody and then can't open a log file of root's.
    """
    lines = conf.read_text(encoding="utf-8").splitlines(keepends=True)
    kept = [each for each in lines if not re.match(r"\s*output\s*=", each)]
    if len(kept) == len(lines):
        return
    logger.warning(f"Ignoring `output` in {template}: the supervisor writes the log")
    conf.write_text("".join(kept), encoding="utf-8")


def configure_stunnel(cfg) -> None:
    """Configure stunnel for HTTPS tunneling."""
    if not cfg.https_enabled:
        return

    logger.info(
        f"Configuring stunnel"
        f" (TLS:{cfg.https_port}"
        f" -> OpenVPN:{cfg.https_internal_port})..."
    )

    # A config left in a persistent volume must not start stunnel on a cert that
    # is no longer there, so every skip below removes it and start_server then
    # reports the missing config.
    template = cfg.server_https_conf.parent / "stunnel-server.conf.template"
    if not template.exists():
        logger.warning("stunnel template not found, skipping")
        cfg.stunnel_conf.unlink(missing_ok=True)
        return

    if not Path(cfg.stunnel_cert).exists():
        logger.warning(f"stunnel cert not found: {cfg.stunnel_cert}")
        logger.warning(
            "HTTPS tunnel will not work - mount TLS certs to /etc/vpn/oauth2-tls/"
        )
        cfg.stunnel_conf.unlink(missing_ok=True)
        return

    if not Path(cfg.stunnel_key).exists():
        logger.warning(f"stunnel key not found: {cfg.stunnel_key}")
        cfg.stunnel_conf.unlink(missing_ok=True)
        return

    variables = {
        "STUNNEL_CERT_PATH": cfg.stunnel_cert,
        "STUNNEL_KEY_PATH": cfg.stunnel_key,
        "OPENVPN_HTTPS_PORT": cfg.https_port,
        "OPENVPN_HTTPS_INTERNAL_PORT": cfg.https_internal_port,
    }

    generate_config(template, cfg.stunnel_conf, variables)
    _drop_log_file(cfg.stunnel_conf, template)

    logger.info(
        f"stunnel configured: port {cfg.https_port}"
        f" -> localhost:{cfg.https_internal_port}"
    )
