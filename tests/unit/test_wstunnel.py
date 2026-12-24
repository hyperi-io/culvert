#  Project:      culvert
#  File:         test_wstunnel.py
#  Purpose:      Tests for wstunnel WireGuard-over-HTTPS module
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

from dataclasses import dataclass, field

import pytest
from lib.wstunnel import _build_wstunnel_command, start_wstunnel
from scalo.logger import logger


@dataclass
class FakeWstunnelCfg:
    wg_https_tunnel_enabled: bool = True
    wg_https_tunnel_port: int = 4443
    wg_port: int = 51820
    stunnel_cert: str = "/etc/vpn/pki/stunnel.pem"
    stunnel_key: str = "/etc/vpn/pki/stunnel.key"
    wg_https_tunnel_path_prefixes: list[str] = field(default_factory=list)


class TestStartWstunnel:
    """start_wstunnel side-effect gate."""

    def test_returns_none_when_disabled(self, manager):
        """No process is started when the HTTPS tunnel is disabled."""
        cfg = FakeWstunnelCfg(wg_https_tunnel_enabled=False)
        assert start_wstunnel(cfg, manager) is None
        assert manager.processes == {}

    def test_path_prefixes_never_reach_the_log(self, manager):
        """The start line logs the command with every prefix masked."""
        cfg = FakeWstunnelCfg(
            wg_https_tunnel_path_prefixes=["s3cret-new", "s3cret-old"]
        )
        logged: list[str] = []
        sink_id = logger.add(
            lambda m: logged.append(m.record["extra"].get("command", "")), level="INFO"
        )
        try:
            start_wstunnel(cfg, manager)
        finally:
            logger.remove(sink_id)
        command = next(line for line in logged if line.startswith("wstunnel"))
        assert "s3cret" not in command
        assert command.count("[CREDENTIAL_FIELD_REDACTED]") == 2


class TestBuildWstunnelCommand:
    """Command construction for the wstunnel server."""

    def test_serves_wss_on_https_tunnel_port(self):
        """The server listens with WSS on the configured HTTPS-tunnel port."""
        cmd = _build_wstunnel_command(FakeWstunnelCfg(wg_https_tunnel_port=8443))
        assert cmd[:2] == ["wstunnel", "server"]
        assert "wss://0.0.0.0:8443" in cmd

    def test_restricts_forwarding_to_local_wireguard(self):
        """Forwarding is restricted to the local WireGuard listener only."""
        cmd = _build_wstunnel_command(FakeWstunnelCfg(wg_port=51900))
        restrict_idx = cmd.index("--restrict-to")
        assert cmd[restrict_idx + 1] == "127.0.0.1:51900"

    def test_wires_tls_cert_and_key(self):
        """The TLS certificate and key paths are passed through."""
        cfg = FakeWstunnelCfg(stunnel_cert="/c/cert.pem", stunnel_key="/c/key.pem")
        cmd = _build_wstunnel_command(cfg)
        assert cmd[cmd.index("--tls-certificate") + 1] == "/c/cert.pem"
        assert cmd[cmd.index("--tls-private-key") + 1] == "/c/key.pem"

    @pytest.mark.parametrize(
        "prefixes",
        [[], ["only"], ["new-one", "old-one"]],
        ids=["unset", "one", "rollover"],
    )
    def test_every_prefix_restricts_the_upgrade_path(self, prefixes):
        """Each configured prefix is accepted. With none, any path is."""
        cmd = _build_wstunnel_command(
            FakeWstunnelCfg(wg_https_tunnel_path_prefixes=prefixes)
        )
        flag = "--restrict-http-upgrade-path-prefix"
        accepted = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == flag]
        assert accepted == prefixes
