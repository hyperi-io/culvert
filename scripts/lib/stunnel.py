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

import os
import re
import shutil
from pathlib import Path

from scalo.logger import logger

from lib.openvpn import generate_config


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
    if cfg.log_mode != "file":
        # In the foreground it logs to stderr too, which the supervisor takes.
        content = cfg.stunnel_conf.read_text()
        cfg.stunnel_conf.write_text(re.sub(r"(?m)^output\s*=.*\n", "", content))

    # Create the stunnel log writable by the dropped-privilege stunnel user.
    # Match the logrotate target (0640 nobody nogroup) rather than leaving it
    # world-writable. The chown is best-effort because it is not permitted
    # where stunnel does not actually run (e.g. unit tests not running as
    # root), and there the 0640 applies to the invoking user instead.
    stunnel_log = cfg.log_dir / "stunnel.log"
    stunnel_log.touch(exist_ok=True)
    os.chmod(stunnel_log, 0o640)
    try:
        shutil.chown(stunnel_log, user="nobody", group="nogroup")
    except PermissionError, LookupError, OSError:
        pass

    logger.info(
        f"stunnel configured: port {cfg.https_port}"
        f" -> localhost:{cfg.https_internal_port}"
    )
