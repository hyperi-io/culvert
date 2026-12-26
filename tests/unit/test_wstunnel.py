#  Project:      culvert
#  File:         test_wstunnel.py
#  Purpose:      Tests for wstunnel WireGuard-over-HTTPS module
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

import stat
from dataclasses import dataclass, field
from pathlib import Path

import pytest
import yaml
from lib.wstunnel import _build_wstunnel_command, start_wstunnel


@dataclass
class FakeWstunnelCfg:
    run_dir: Path
    wg_https_tunnel_enabled: bool = True
    wg_https_tunnel_port: int = 4443
    wg_port: int = 51820
    stunnel_cert: str = "/etc/vpn/pki/stunnel.pem"
    stunnel_key: str = "/etc/vpn/pki/stunnel.key"
    wg_https_tunnel_path_prefixes: list[str] = field(default_factory=list)


class _Tagged(yaml.SafeLoader):
    """Read wstunnel's `!Tunnel` and `!PathPrefix` tags as one-key mappings."""


def _tagged(loader, suffix, node):
    if isinstance(node, yaml.ScalarNode):
        return {suffix: loader.construct_scalar(node)}
    return {suffix: loader.construct_mapping(node, deep=True)}


_Tagged.add_multi_constructor("!", _tagged)


def _rules(cfg: FakeWstunnelCfg) -> list[dict]:
    """The restrictions the command points wstunnel at."""
    cmd = _build_wstunnel_command(cfg)
    path = Path(cmd[cmd.index("--restrict-config") + 1])
    return yaml.load(path.read_text(encoding="utf-8"), Loader=_Tagged)["restrictions"]


class TestStartWstunnel:
    """start_wstunnel side-effect gate."""

    def test_returns_none_when_disabled(self, manager, tmp_path):
        """No process is started when the HTTPS tunnel is disabled."""
        cfg = FakeWstunnelCfg(tmp_path, wg_https_tunnel_enabled=False)
        assert start_wstunnel(cfg, manager) is None
        assert manager.processes == {}


class TestBuildWstunnelCommand:
    """Command construction for the wstunnel server."""

    def test_serves_wss_on_https_tunnel_port(self, tmp_path):
        """The server listens with WSS on the configured HTTPS-tunnel port."""
        cfg = FakeWstunnelCfg(tmp_path, wg_https_tunnel_port=8443)
        cmd = _build_wstunnel_command(cfg)
        assert cmd[:2] == ["wstunnel", "server"]
        assert "wss://0.0.0.0:8443" in cmd

    def test_wires_tls_cert_and_key(self, tmp_path):
        """The TLS certificate and key paths are passed through."""
        cfg = FakeWstunnelCfg(
            tmp_path, stunnel_cert="/c/cert.pem", stunnel_key="/c/key.pem"
        )
        cmd = _build_wstunnel_command(cfg)
        assert cmd[cmd.index("--tls-certificate") + 1] == "/c/cert.pem"
        assert cmd[cmd.index("--tls-private-key") + 1] == "/c/key.pem"

    @pytest.mark.parametrize(
        ("prefixes", "matches"),
        [
            pytest.param([], [[{"Any": ""}]], id="unset"),
            pytest.param(["k3y"], [[{"PathPrefix": "^k3y$"}]], id="one"),
            pytest.param(
                ["new.~one", "old-one"],
                [
                    [{"PathPrefix": "^new\\.\\~one$"}],
                    [{"PathPrefix": "^old\\-one$"}],
                ],
                id="rollover",
            ),
        ],
    )
    def test_the_rules_hold_each_prefix_and_local_wireguard(
        self, tmp_path, prefixes, matches
    ):
        """Each prefix is matched whole, and only the local listener is reachable."""
        cfg = FakeWstunnelCfg(
            tmp_path, wg_port=51900, wg_https_tunnel_path_prefixes=prefixes
        )

        rules = _rules(cfg)

        assert [rule["match"] for rule in rules] == matches
        local = {"port": ["51900"], "host": "^$", "cidr": ["127.0.0.1/32"]}
        assert all(rule["allow"] == [{"Tunnel": local}] for rule in rules)

    def test_no_prefix_reaches_the_command_line(self, tmp_path):
        """`ps` shows the command, so the prefixes sit in a file its owner alone reads."""
        cfg = FakeWstunnelCfg(
            tmp_path, wg_https_tunnel_path_prefixes=["s3cret-new", "s3cret-old"]
        )

        cmd = _build_wstunnel_command(cfg)

        assert "s3cret" not in " ".join(cmd)
        written = Path(cmd[cmd.index("--restrict-config") + 1])
        assert stat.S_IMODE(written.stat().st_mode) == 0o600
