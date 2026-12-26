#  Project:      culvert
#  File:         test_openvpn.py
#  Purpose:      Tests for OpenVPN config generation module
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

import json
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

import lib.health
import lib.openvpn as openvpn_mod
import lib.process
import pytest
from lib.config import Config, openvpn_listeners
from lib.openvpn import (
    _apply_common_options,
    _strip_timestamps,
    auto_generate_clients,
    configure_servers,
    generate_config,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_TEMPLATES = (
    "server.conf.template",
    "server-tcp.conf.template",
    "server-https.conf.template",
)


class TestShippedServerTemplates:
    """Assertions against the templates that actually ship in the image."""

    @pytest.mark.parametrize("name", SERVER_TEMPLATES)
    def test_the_control_channel_offer(self, name):
        """Hybrid ML-KEM leads, classical groups stay, and AES-256 is the one suite."""
        text = (REPO_ROOT / "config" / name).read_text(encoding="utf-8")
        offered = {
            key: [
                line.split(None, 1)[1].split(":")
                for line in text.splitlines()
                if line.startswith(f"{key} ")
            ]
            for key in ("tls-groups", "tls-ciphersuites")
        }
        assert offered == {
            "tls-groups": [["SecP384r1MLKEM1024", "X25519MLKEM768", "secp384r1"]],
            "tls-ciphersuites": [["TLS_AES_256_GCM_SHA384"]],
        }

    @pytest.mark.parametrize("name", SERVER_TEMPLATES)
    def test_no_windows_only_option_is_pushed(self, name):
        """block-outside-dns is fatal to a non-Windows OpenVPN 2.7 client.

        An option the client does not recognise in a PUSH_REPLY aborts the whole
        option import, so pushing this to everyone means no Linux or macOS client
        on a current OpenVPN can bring the tunnel up at all. It belongs in the
        client config, commented, where a Windows user can enable it.
        """
        text = (REPO_ROOT / "config" / name).read_text(encoding="utf-8")
        pushes = [
            line
            for line in text.splitlines()
            if line.strip().startswith("push ") and "block-outside-dns" in line
        ]
        assert not pushes, f"{name} pushes a Windows-only option: {pushes}"

    @pytest.mark.parametrize("name", SERVER_TEMPLATES)
    def test_the_serial_hook_is_the_only_script_run(self, name):
        """A revocation ends one session by the serial this hook records."""
        text = (REPO_ROOT / "config" / name).read_text(encoding="utf-8")
        hooks = ("script-security", "learn-address", "client-connect", "tls-verify")
        active = [
            line
            for line in text.splitlines()
            if line.startswith((*hooks, "client-disconnect"))
        ]
        assert active == [
            "script-security 2",
            "learn-address /usr/local/bin/record-serial",
        ]

    @pytest.mark.parametrize("name", SERVER_TEMPLATES)
    def test_status_file_is_the_format_metrics_reads(self, name):
        """The metrics collector reads tab-separated status-version 3 only.

        OpenVPN writes version 1 unless told otherwise, and the collector then
        counts no client on any listener.
        """
        from lib.metrics import OPENVPN_STATUS_FILES

        lines = (REPO_ROOT / "config" / name).read_text(encoding="utf-8").splitlines()
        directives = {
            line.split()[0]: line.split()[1:]
            for line in (raw.strip() for raw in lines)
            if line and not line.startswith("#")
        }
        assert directives.get("status-version") == ["3"], name
        assert directives["status"][0] in OPENVPN_STATUS_FILES, name
        # A start deletes these, so none may sit where instances share logs.
        assert directives["status"][0].startswith("/run/vpn/"), name

    @pytest.mark.parametrize(
        ("protocol", "name", "line"),
        [
            pytest.param("both", "own.log", "status {path} 10", id="bare"),
            pytest.param("both", "my own.log", 'status "{path}" 10', id="quoted"),
            pytest.param("both", "own.log", "status '{path}' # theirs", id="comment"),
            # No OpenVPN listener, so nothing an earlier run left is counted.
            pytest.param("wireguard", "own.log", "status {path} 10", id="wireguard"),
        ],
    )
    def test_a_mounted_templates_status_file_is_still_counted(
        self, tmp_path, monkeypatch, clean_env, protocol, name, line
    ):
        """An operator's own template can name any path."""
        from lib import metrics
        from lib.config import Config
        from lib.process import connected_clients

        shipped = dict(metrics.OPENVPN_STATUS_FILES)
        monkeypatch.setattr(metrics, "OPENVPN_STATUS_FILES", shipped)
        own = tmp_path / name
        own.write_text("CLIENT_LIST\talice\t1.2.3.4:5\t10.8.0.2\n", encoding="utf-8")
        conf = tmp_path / "server.conf"
        conf.write_text(f"port 1194\n{line.format(path=own)}\n", encoding="utf-8")
        cfg = Config(server_cn="vpn.example.com", server_conf=conf, protocol=protocol)

        metrics.use_rendered_status_files(cfg)

        counted = {} if protocol == "wireguard" else {str(own): "udp"}
        assert metrics.OPENVPN_STATUS_FILES == counted
        assert connected_clients() == len(counted)

    def test_https_listener_binds_loopback_only(self):
        """The stunnel-fronted listener must not be reachable directly.

        stunnel terminates TLS and connects to 127.0.0.1, so loopback is all this
        instance needs. Without an explicit `local`, OpenVPN binds every
        interface - and on Kubernetes that publishes a plain TCP listener on the
        pod IP, reachable by any pod, which skips the TLS wrap the listener
        exists to travel inside.
        """
        text = (REPO_ROOT / "config" / "server-https.conf.template").read_text(
            encoding="utf-8"
        )
        directives = [
            line.strip()
            for line in text.splitlines()
            if line.strip().startswith("local ")
        ]
        assert directives == ["local 127.0.0.1"], (
            f"server-https.conf.template must bind loopback only, found: {directives}"
        )


class TestGenerateConfig:
    """Tests for template-based config generation."""

    def test_substitutes_variables(self, tmp_path):
        """Variables are replaced in template."""
        template = tmp_path / "tmpl.conf"
        template.write_text("port ${PORT}\nnetwork ${NETWORK}\n")
        output = tmp_path / "out.conf"

        generate_config(template, output, {"PORT": "1194", "NETWORK": "10.0.0.0"})

        content = output.read_text()
        assert "port 1194" in content
        assert "network 10.0.0.0" in content

    def test_missing_template_does_not_create_output(self, tmp_path):
        """If template doesn't exist, output is not created."""
        output = tmp_path / "out.conf"
        generate_config(tmp_path / "nonexistent.conf", output, {})
        assert not output.exists()

    def test_integer_variables_converted(self, tmp_path):
        """Integer values are stringified."""
        template = tmp_path / "tmpl.conf"
        template.write_text("mtu ${MTU}\n")
        output = tmp_path / "out.conf"

        generate_config(template, output, {"MTU": 1500})

        assert "mtu 1500" in output.read_text()

    def test_unmatched_variables_kept(self, tmp_path):
        """Variables not in the dict stay as-is."""
        template = tmp_path / "tmpl.conf"
        template.write_text("${KNOWN} ${UNKNOWN}\n")
        output = tmp_path / "out.conf"

        generate_config(template, output, {"KNOWN": "yes"})

        content = output.read_text()
        assert "yes" in content
        assert "${UNKNOWN}" in content

    def test_empty_variables_dict(self, tmp_path):
        """Empty variables dict produces exact template copy."""
        template = tmp_path / "tmpl.conf"
        template.write_text("static content\n")
        output = tmp_path / "out.conf"

        generate_config(template, output, {})
        assert output.read_text() == "static content\n"


class TestApplyCommonOptions:
    """Tests for DNS, routes, full tunnel config injection."""

    @dataclass
    class FakeCfg:
        dns_domain: str = ""
        push_routes: str = ""
        full_tunnel: bool = False

    def test_no_options_no_change(self):
        """No options set leaves content unchanged."""
        cfg = self.FakeCfg()
        content = _apply_common_options("base\n", cfg)
        assert content == "base\n"

    def test_dns_domain_pushed(self):
        """DNS domain adds dhcp-option push."""
        cfg = self.FakeCfg(dns_domain="example.com")
        content = _apply_common_options("", cfg)
        assert 'push "dhcp-option DOMAIN example.com"' in content

    def test_push_routes_added(self):
        """CIDR routes are converted to push route directives."""
        cfg = self.FakeCfg(push_routes="10.0.0.0/24,172.16.0.0/16")
        content = _apply_common_options("", cfg)
        assert 'push "route 10.0.0.0 255.255.255.0"' in content
        assert 'push "route 172.16.0.0 255.255.0.0"' in content

    def test_full_tunnel_adds_redirect(self):
        """Full tunnel adds redirect-gateway directive."""
        cfg = self.FakeCfg(full_tunnel=True)
        content = _apply_common_options("", cfg)
        assert 'push "redirect-gateway def1 bypass-dhcp"' in content
        assert 'push "route-ipv6 2000::/3"' in content
        assert 'push "block-ipv6"' in content
        assert "ifconfig-ipv6" not in content

    def test_split_tunnel_leaves_ipv6_alone(self):
        content = _apply_common_options("", self.FakeCfg(full_tunnel=False))
        assert "redirect-gateway" not in content
        assert "block-ipv6" not in content

    def test_all_options_combined(self):
        """All options work together."""
        cfg = self.FakeCfg(
            dns_domain="corp.io",
            push_routes="10.0.0.0/8",
            full_tunnel=True,
        )
        content = _apply_common_options("base\n", cfg)
        assert "dhcp-option DOMAIN corp.io" in content
        assert 'push "route 10.0.0.0 255.0.0.0"' in content
        assert "redirect-gateway def1 bypass-dhcp" in content

    def test_push_routes_unparseable_skipped(self):
        """An entry that is not an address is skipped."""
        cfg = self.FakeCfg(push_routes="invalid,10.0.0.0/24")
        content = _apply_common_options("", cfg)
        assert "invalid" not in content
        assert "10.0.0.0" in content

    def test_push_route_bare_address_is_a_host_route(self):
        """validate_cidr_routes accepts a bare address, so it must be pushed."""
        cfg = self.FakeCfg(push_routes="10.1.2.3")
        content = _apply_common_options("", cfg)
        assert 'push "route 10.1.2.3 255.255.255.255"' in content

    def test_multiple_routes_comma_separated(self):
        """Multiple comma-separated routes all added."""
        cfg = self.FakeCfg(push_routes="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16")
        content = _apply_common_options("", cfg)
        lines_with_route = [line for line in content.split("\n") if "push" in line]
        assert len(lines_with_route) == 3


class TestStripTimestamps:
    """Tests for config comparison timestamp stripping."""

    def test_strips_date_comments(self):
        """Lines with dates in comments are removed."""
        content = (
            "# Generated: 2026-04-01\n"
            "remote vpn.example.com 1194\n"
            "# Culvert v2.0.0\n"
            "proto udp\n"
        )
        result = _strip_timestamps(content)
        assert "Generated" not in result
        assert "Culvert" not in result
        assert "remote vpn.example.com 1194" in result
        assert "proto udp" in result

    def test_preserves_non_date_comments(self):
        """Regular comments without dates are kept."""
        content = "# This is a normal comment\nline2\n"
        result = _strip_timestamps(content)
        assert "normal comment" in result

    def test_empty_content(self):
        """Empty content returns empty string."""
        assert _strip_timestamps("") == ""

    def test_no_timestamps_unchanged(self):
        """Content without timestamps is unchanged."""
        content = "remote vpn.example.com\nproto udp\n"
        assert _strip_timestamps(content) == content


class TestConfigGenerationTempFile:
    """Config generation must rename within the destination filesystem."""

    def test_temp_file_created_beside_destination(self, tmp_path, monkeypatch):
        """NamedTemporaryFile gets dir=<dest parent> so rename never crosses fs."""
        server_dir = tmp_path / "etc-vpn-server"
        server_dir.mkdir()
        (server_dir / "server.conf.template").write_text(
            "port ${OPENVPN_UDP_PORT}\nlog-append /var/log/vpn/openvpn.log\n"
        )

        cfg = Config()
        cfg.server_conf = server_dir / "server.conf"
        cfg.udp_enabled = True

        captured = {}
        real_ntf = openvpn_mod.tempfile.NamedTemporaryFile

        def spy(*args, **kwargs):
            captured["dir"] = kwargs.get("dir")
            return real_ntf(*args, **kwargs)

        monkeypatch.setattr(openvpn_mod.tempfile, "NamedTemporaryFile", spy)

        configure_servers(cfg)

        assert captured["dir"] == server_dir
        assert cfg.server_conf.exists()
        assert "port 1194" in cfg.server_conf.read_text()


# Listener name -> (template, Config field naming its output).
LISTENERS = {
    "udp": ("server.conf.template", "server_conf"),
    "tcp": ("server-tcp.conf.template", "server_tcp_conf"),
    "https": ("server-https.conf.template", "server_https_conf"),
}


class TestShippedListenerRender:
    """Each listener rendered from the template the image ships."""

    @pytest.fixture
    def server_dir(self, tmp_path):
        """A server directory holding copies of the shipped templates."""
        server = tmp_path / "server"
        server.mkdir()
        for template, _ in LISTENERS.values():
            (server / template).write_text(
                (REPO_ROOT / "config" / template).read_text(encoding="utf-8"),
                encoding="utf-8",
            )
        return server

    @staticmethod
    def _cfg(server_dir, **overrides):
        cfg = Config(
            udp_enabled=True,
            tcp_enabled=True,
            https_enabled=True,
            server_conf=server_dir / "server.conf",
            server_tcp_conf=server_dir / "server-tcp.conf",
            server_https_conf=server_dir / "server-https.conf",
        )
        for name, value in overrides.items():
            setattr(cfg, name, value)
        return cfg

    @staticmethod
    def _render(listener, cfg):
        _, field = LISTENERS[listener]
        configure_servers(cfg)
        return getattr(cfg, field).read_text(encoding="utf-8")

    @pytest.mark.parametrize("listener", sorted(LISTENERS))
    def test_every_placeholder_is_substituted(self, server_dir, listener):
        """OpenVPN refuses a config that still carries a ${...} placeholder."""
        rendered = self._render(listener, self._cfg(server_dir))
        assert "${" not in rendered

    def test_each_template_opens_the_device_its_listener_names(self, server_dir):
        """A restart clears that device, so the two have to agree."""
        cfg = self._cfg(server_dir)
        configure_servers(cfg)

        for listener in openvpn_listeners(cfg):
            assert f"\ndev {listener.device}\n" in listener.conf.read_text("utf-8")

    @pytest.mark.parametrize(
        ("kind", "deleted"),
        [("ovpn", True), ("tun", False), (None, False)],
        ids=["dco", "another-kind", "absent"],
    )
    def test_only_a_dco_device_is_removed(self, monkeypatch, kind, deleted):
        calls: list[list[str]] = []

        def fake_run(cmd, **_kwargs):
            calls.append(cmd)
            shown = json.dumps([{"linkinfo": {"info_kind": kind}}])
            return subprocess.CompletedProcess(cmd, 1 if kind is None else 0, shown, "")

        monkeypatch.setattr(openvpn_mod, "run", fake_run)

        openvpn_mod.remove_dco_leftover("tun0")

        assert (["ip", "link", "del", "dev", "tun0"] in calls) is deleted

    @pytest.mark.parametrize("listener", sorted(LISTENERS))
    @pytest.mark.parametrize(
        ("mode", "configured", "on_disk", "checked"),
        [
            pytest.param("local", "", False, True, id="local"),
            pytest.param("external", "", False, False, id="no-crl-supplied"),
            pytest.param("external", "/mnt/crl.pem", False, True, id="not-yet-here"),
            pytest.param("external", "", True, True, id="mounted"),
        ],
    )
    def test_crl_verify_is_left_out_only_with_no_crl(
        self, server_dir, tmp_path, listener, mode, configured, on_disk, checked
    ):
        """OpenVPN refuses to start on a crl-verify file that does not exist."""
        pki = tmp_path / "pki"
        pki.mkdir()
        if on_disk:
            (pki / "crl.pem").write_text("crl", encoding="utf-8")
        cfg = self._cfg(
            server_dir, pki_mode=mode, secrets_crl_path=configured, pki_dir=pki
        )

        rendered = self._render(listener, cfg)

        lines = [ln for ln in rendered.splitlines() if ln.startswith("crl-verify ")]
        assert bool(lines) is checked, lines

    def test_each_listener_binds_its_own_port(self, server_dir):
        cfg = self._cfg(
            server_dir, udp_port=11940, tcp_port=11941, https_internal_port=11942
        )
        assert "port 11940" in self._render("udp", cfg)
        assert "port 11941" in self._render("tcp", cfg)
        assert "port 11942" in self._render("https", cfg)

    @pytest.mark.parametrize("mode", ["stdout", "both"])
    @pytest.mark.parametrize("listener", sorted(LISTENERS))
    def test_stdout_log_mode_reaches_every_listener(self, server_dir, listener, mode):
        """A listener still logging to a file hides its failure inside the pod."""
        rendered = self._render(listener, self._cfg(server_dir, log_mode=mode))
        active = [
            line for line in rendered.splitlines() if line.startswith("log-append")
        ]
        assert active == [], f"{listener} still logs to a file: {active}"

    @pytest.mark.parametrize("listener", sorted(LISTENERS))
    def test_file_log_mode_keeps_each_listeners_own_log(self, server_dir, listener):
        rendered = self._render(listener, self._cfg(server_dir, log_mode="file"))
        assert "\nlog-append /var/log/vpn/openvpn" in rendered

    @pytest.mark.parametrize("listener", sorted(LISTENERS))
    def test_common_options_reach_every_listener(self, server_dir, listener):
        cfg = self._cfg(
            server_dir,
            dns_domain="corp.example.test",
            push_routes="10.20.0.0/16",
            full_tunnel=True,
        )
        rendered = self._render(listener, cfg)
        assert 'push "dhcp-option DOMAIN corp.example.test"' in rendered
        assert 'push "route 10.20.0.0 255.255.0.0"' in rendered
        assert 'push "redirect-gateway def1 bypass-dhcp"' in rendered
        assert 'push "block-ipv6"' in rendered

    @pytest.mark.parametrize("listener", sorted(LISTENERS))
    def test_disabled_listener_writes_nothing(self, server_dir, listener):
        cfg = self._cfg(
            server_dir, udp_enabled=False, tcp_enabled=False, https_enabled=False
        )
        _, field = LISTENERS[listener]
        configure_servers(cfg)
        assert not getattr(cfg, field).exists()

    @pytest.mark.parametrize("listener", sorted(LISTENERS))
    def test_missing_template_writes_nothing(self, tmp_path, listener):
        empty = tmp_path / "empty"
        empty.mkdir()
        cfg = self._cfg(empty)
        _, field = LISTENERS[listener]
        configure_servers(cfg)
        assert not getattr(cfg, field).exists()
        assert list(empty.iterdir()) == [], "a temp file was left behind"


class TestStartServerReadiness:
    """start_server reports ready only when every listener it needs is running."""

    class StoppedError(Exception):
        """Raised in place of the supervisor's wait so the test regains control."""

    @pytest.fixture
    def serving(self, manager, tmp_path, monkeypatch):
        """start_server on an HTTPS-only config, with children swapped for sleep."""
        from types import SimpleNamespace

        from lib.health import health

        def waited(_seconds):
            raise self.StoppedError

        real_start = manager.start
        monkeypatch.setattr(
            manager,
            "start",
            lambda name, cmd, daemon=False, **_kwargs: real_start(
                name, ["sleep", "30"], daemon
            ),
        )
        monkeypatch.setattr(lib.process.time, "sleep", waited)
        monkeypatch.setattr(Path, "mkdir", lambda *_args, **_kwargs: None)
        monkeypatch.setattr(openvpn_mod, "SERIALS_DIR", tmp_path)
        # Readiness follows the children here, not an openvpn on this host.
        monkeypatch.setattr(lib.health, "_children", manager)
        monkeypatch.setattr(lib.health, "_check_vpn_alive", lambda: True)
        health.set_started(False)
        health.set_ready(False)
        cfg = SimpleNamespace(
            pki_mode="local",
            protocol="openvpn",
            udp_enabled=False,
            udp_port=1194,
            udp_network="10.8.0.0",
            udp_netmask="255.255.255.0",
            https_enabled=True,
            https_port=443,
            https_network="10.8.2.0",
            https_netmask="255.255.255.0",
            tcp_enabled=False,
            tcp_port=1194,
            tcp_network="10.8.1.0",
            tcp_netmask="255.255.255.0",
            oauth2_udp_enabled=False,
            oauth2_tcp_enabled=False,
            oauth2_https_enabled=False,
            any_oauth2=False,
            stunnel_conf=tmp_path / "stunnel.conf",
            server_https_conf=tmp_path / "server-https.conf",
            https_internal_port=1195,
            server_conf=tmp_path / "server.conf",
            server_tcp_conf=tmp_path / "server-tcp.conf",
            oauth2_udp_port=9000,
            oauth2_https_port=9001,
            oauth2_tcp_port=9002,
        )
        yield cfg, health
        health.set_started(False)
        health.set_ready(False)

    def test_ready_when_stunnel_and_openvpn_started(self, serving, manager):
        cfg, health = serving
        cfg.stunnel_conf.write_text("cert = x")
        with pytest.raises(self.StoppedError):
            openvpn_mod.start_server(cfg, manager)
        assert health.is_ready() is True

    def test_a_handled_signal_leaves_the_server_waiting(
        self, serving, manager, monkeypatch
    ):
        """A wait returns after a SIGHUP, and returning here ends the container."""
        cfg, _ = serving
        cfg.stunnel_conf.write_text("cert = x")
        handled = iter(["SIGHUP"])

        def waited(_seconds):
            if next(handled, None) is None:
                raise self.StoppedError

        monkeypatch.setattr(lib.process.time, "sleep", waited)

        with pytest.raises(self.StoppedError):
            openvpn_mod.start_server(cfg, manager)

    def test_missing_stunnel_config_is_not_ready(self, serving, manager):
        cfg, health = serving
        with pytest.raises(self.StoppedError):
            openvpn_mod.start_server(cfg, manager)
        assert health.is_started() is True
        assert health.is_ready() is False
        assert manager.unhealthy() == ["stunnel"]


@dataclass
class _Refresh:
    """A startup refresh to run, the clients dir it writes and what it generates."""

    cfg: Config
    clients: Path
    generated: dict[str, bytes]

    def __call__(self) -> None:
        auto_generate_clients(self.cfg)


class TestAutoGenerateClients:
    """A startup refresh must leave every served file holding the same configs."""

    @pytest.fixture
    def refresh(self, tmp_path, monkeypatch):
        """auto_generate_clients with generate-client swapped for a stand-in.

        The stand-in writes the files in `generated` into the --output dir.
        """
        clients = tmp_path / "clients"
        clients.mkdir()
        cfg = Config()
        cfg.pki_dir = tmp_path / "pki"
        cfg.protocol = "both"
        generated: dict[str, bytes] = {}

        def fake_run(cmd, **_kwargs):
            out = Path(cmd[cmd.index("--output") + 1])
            for name, data in generated.items():
                target = out / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        monkeypatch.setattr(openvpn_mod, "CLIENTS_DIR", clients)
        monkeypatch.setattr(openvpn_mod, "run", fake_run)

        return _Refresh(cfg, clients, generated)

    def test_both_protocols_are_asked_for_in_one_run(self, refresh, monkeypatch):
        """A shared key's run uses the real script, in test_generate_client."""
        asked: list[str] = []
        monkeypatch.setattr(
            openvpn_mod,
            "run",
            lambda cmd, **_kwargs: (
                asked.append(cmd[cmd.index("--protocol") + 1])
                or subprocess.CompletedProcess(cmd, 0, "", "")
            ),
        )
        refresh()
        assert asked == ["all"]

    def test_the_childs_warnings_reach_the_server_log(
        self, refresh, monkeypatch, capsys
    ):
        """A run that succeeds still says what the operator has to do by hand."""
        warned = subprocess.CompletedProcess([], 0, "", "WARNING No route written\n")
        monkeypatch.setattr(openvpn_mod, "run", lambda _cmd, **_kwargs: warned)

        refresh()

        assert "No route written" in capsys.readouterr().err

    def test_a_changed_client_gets_every_regenerated_file(self, refresh):
        """The zip and the stunnel and WireGuard configs follow the .ovpn."""
        (refresh.clients / "a-udp-split.ovpn").write_text("old\n", encoding="utf-8")
        (refresh.clients / "a.zip").write_bytes(b"old zip")
        refresh.generated.update(
            {
                "a-udp-split.ovpn": b"new\n",
                "a-stunnel.conf": b"stunnel\n",
                "a.zip": b"new zip",
                "a/wg-split.conf": b"wg\n",
            }
        )

        refresh()

        for name, data in refresh.generated.items():
            path = refresh.clients / name
            assert path.read_bytes() == data
            assert stat.S_IMODE(path.stat().st_mode) == 0o600

    def test_an_unchanged_client_is_left_alone(self, refresh):
        """A regenerated zip differs on every run, so it alone is no change."""
        (refresh.clients / "a-udp-split.ovpn").write_text(
            "# Generated: 2026-01-01\nsame\n", encoding="utf-8"
        )
        (refresh.clients / "a.zip").write_bytes(b"old zip")
        refresh.generated.update(
            {
                "a-udp-split.ovpn": b"# Generated: 2026-02-02\nsame\n",
                "a.zip": b"new zip",
            }
        )

        refresh()

        assert (refresh.clients / "a.zip").read_bytes() == b"old zip"
        assert b"2026-01-01" in (refresh.clients / "a-udp-split.ovpn").read_bytes()

    def test_a_changed_conf_alone_refreshes_the_zip(self, refresh):
        """A stunnel or WireGuard change counts although the .ovpn files did not move."""
        (refresh.clients / "a-udp-split.ovpn").write_text("same\n", encoding="utf-8")
        (refresh.clients / "a-stunnel.conf").write_text("old\n", encoding="utf-8")
        (refresh.clients / "a.zip").write_bytes(b"old zip")
        refresh.generated.update(
            {
                "a-udp-split.ovpn": b"same\n",
                "a-stunnel.conf": b"new\n",
                "a.zip": b"new zip",
            }
        )

        refresh()

        assert (refresh.clients / "a-stunnel.conf").read_bytes() == b"new\n"
        assert (refresh.clients / "a.zip").read_bytes() == b"new zip"
