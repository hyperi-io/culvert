#  Project:      culvert
#  File:         test_oauth2.py
#  Purpose:      Tests for lib/oauth2.py process supervision
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Unit tests for lib/oauth2.py."""

from pathlib import Path

import lib.oauth2 as oauth2
import pytest
from lib.config import Config

SERVER_CN = "vpn.example.test"


class FakeProcessManager:
    """Records start() calls the way ProcessManager would track processes."""

    def __init__(self):
        self.processes = {}
        self.started = {}
        self.essential = {}
        self.on_kill = {}

    def start(self, name, cmd, daemon=False, on_kill=None, essential=True):
        self.started[name] = cmd
        self.essential[name] = essential
        self.on_kill[name] = on_kill
        self.processes[name] = object()
        return self.processes[name]


class TestStartOAuth2Supervision:
    """start_oauth2 must register each instance with the ProcessManager."""

    def test_registers_one_process_per_enabled_listener(self, monkeypatch):
        monkeypatch.setattr(oauth2.Path, "mkdir", lambda self, *a, **k: None)
        monkeypatch.setattr(oauth2.Path, "exists", lambda self: True)

        cfg = Config()
        cfg.udp_enabled = True
        cfg.oauth2_udp_enabled = True
        cfg.tcp_enabled = True
        cfg.oauth2_tcp_enabled = True
        cfg.https_enabled = False
        cfg.oauth2_https_enabled = False

        pm = FakeProcessManager()
        oauth2.start_oauth2(cfg, pm)

        assert pm.started["oauth2-udp"][:2] == ["openvpn-auth-oauth2", "--config"]
        assert "config-udp.yaml" in pm.started["oauth2-udp"][2]
        assert pm.started["oauth2-tcp"][:2] == ["openvpn-auth-oauth2", "--config"]
        assert "config-tcp.yaml" in pm.started["oauth2-tcp"][2]
        # HTTPS listener disabled -> no instance registered.
        assert "oauth2-https" not in pm.started
        assert pm.essential == {"oauth2-udp": False, "oauth2-tcp": False}

    def test_stale_config_for_disabled_listener_is_not_started(self, monkeypatch):
        """A config file left over for a now-disabled OAuth2 listener is ignored."""
        # Every config-*.yaml exists on disk (stale from a previous run)...
        monkeypatch.setattr(oauth2.Path, "mkdir", lambda self, *a, **k: None)
        monkeypatch.setattr(oauth2.Path, "exists", lambda self: True)

        cfg = Config()
        cfg.udp_enabled = True
        cfg.oauth2_udp_enabled = True
        # ...but TCP transport is up with OAuth2 turned OFF.
        cfg.tcp_enabled = True
        cfg.oauth2_tcp_enabled = False
        cfg.https_enabled = False
        cfg.oauth2_https_enabled = False

        pm = FakeProcessManager()
        oauth2.start_oauth2(cfg, pm)

        assert "oauth2-udp" in pm.started
        assert "oauth2-tcp" not in pm.started  # disabled despite stale config

    def test_no_oauth2_enabled_starts_nothing(self, monkeypatch):
        monkeypatch.setattr(oauth2.Path, "mkdir", lambda self, *a, **k: None)
        monkeypatch.setattr(oauth2.Path, "exists", lambda self: True)

        cfg = Config()
        cfg.oauth2_udp_enabled = False
        cfg.oauth2_tcp_enabled = False
        cfg.oauth2_https_enabled = False

        pm = FakeProcessManager()
        oauth2.start_oauth2(cfg, pm)
        assert pm.started == {}

    def test_a_listener_with_no_management_socket_still_gets_its_helper(
        self, monkeypatch
    ):
        """The supervisor restarts it until the listener is there to dial."""
        monkeypatch.setattr(oauth2.Path, "mkdir", lambda self, *a, **k: None)
        monkeypatch.setattr(oauth2.Path, "exists", lambda self: self.suffix == ".yaml")
        monkeypatch.setattr(oauth2, "MANAGEMENT_SOCKET_SECONDS", 0)
        cfg = Config(udp_enabled=True, oauth2_udp_enabled=True)
        pm = FakeProcessManager()

        oauth2.start_oauth2(cfg, pm)

        assert list(pm.started) == ["oauth2-udp"]

    def test_a_dead_helper_takes_only_its_pass_through_socket_with_it(
        self, monkeypatch, tmp_path
    ):
        """Left behind, revocation would dial it instead of the listener's socket."""
        exists = Path.exists
        monkeypatch.setattr(
            oauth2.Path, "exists", lambda p: p.suffix == ".yaml" or exists(p)
        )
        own = tmp_path / "management-udp.sock"
        passthrough = tmp_path / "passthrough-udp.sock"
        own.touch()
        passthrough.touch()
        pm = FakeProcessManager()

        oauth2.start_oauth2(
            Config(udp_enabled=True, oauth2_udp_enabled=True), pm, run_dir=tmp_path
        )
        pm.on_kill["oauth2-udp"]()
        pm.on_kill["oauth2-udp"]()

        assert not passthrough.exists()
        assert own.exists()


class TestOAuth2ConfigSchema:
    """The generated config must load under openvpn-auth-oauth2's strict schema."""

    def test_emits_only_keys_the_pinned_release_accepts(self):
        """An unknown key stops the binary at startup, and CI never runs it."""
        cfg = Config()
        cfg.server_cn = "vpn.example.test"
        cfg.oauth2_issuer = "https://idp.example.test"
        cfg.oauth2_client_id = "culvert"
        cfg.oauth2_client_secret = "client-secret"
        cfg.oauth2_tls_cert = "/etc/vpn/oauth2-tls/fullchain.pem"
        cfg.oauth2_tls_key = "/etc/vpn/oauth2-tls/privkey.pem"
        cfg.oauth2_template = "/etc/vpn/oauth2-template.html"
        cfg.oauth2_validate_groups = "vpn-users, admins"

        config = oauth2._oauth2_config(
            cfg, 9000, "/run/vpn/management-udp.sock", "h" * 32, "m" * 32
        )

        assert {section: sorted(body) for section, body in config.items()} == {
            "http": [
                "assets-path",
                "baseurl",
                "cert",
                "key",
                "listen",
                "secret",
                "template",
                "tls",
            ],
            "oauth2": ["client", "issuer", "scopes", "validate"],
            "openvpn": ["addr", "pass-through", "password"],
            "log": ["level"],
        }
        assert config["openvpn"]["pass-through"] == {
            "enabled": True,
            "address": "unix:///run/vpn/passthrough-udp.sock",
            "password": "m" * 32,
            "socket-mode": "0600",
        }
        assert sorted(config["oauth2"]["client"]) == ["id", "secret"]
        assert config["oauth2"]["validate"] == {"groups": ["vpn-users", "admins"]}
        assert config["openvpn"]["addr"] == "unix:///run/vpn/management-udp.sock"

    @pytest.mark.parametrize(
        ("groups", "expression", "ipaddr", "validate", "check"),
        [
            pytest.param("", "", False, None, None, id="neither"),
            pytest.param(
                "",
                " openvpn.commonName == user.username ",
                False,
                {"expression": "openvpn.commonName == user.username"},
                None,
                id="rule-only",
            ),
            pytest.param(
                "vpn-users",
                "openvpn.commonName == user.username",
                True,
                {
                    "groups": ["vpn-users"],
                    "expression": "openvpn.commonName == user.username",
                },
                {"ipaddr": True},
                id="groups-rule-and-ipaddr",
            ),
            pytest.param("", "   ", True, None, {"ipaddr": True}, id="blank-rule"),
        ],
    )
    def test_login_rule_and_ip_check_reach_their_upstream_keys(
        self, groups, expression, ipaddr, validate, check
    ):
        """oauth2.validate.expression and http.check.ipaddr, as 2.3.3 names them.

        Both were loaded by the 2.3.3 binary, and a bad field in the rule stopped it
        at startup with a CEL compile error.
        """
        cfg = Config()
        cfg.server_cn = SERVER_CN
        cfg.oauth2_validate_groups = groups
        cfg.oauth2_validate_expression = expression
        cfg.oauth2_check_ipaddr = ipaddr

        config = oauth2._oauth2_config(
            cfg, 9000, "/run/vpn/management-udp.sock", "h" * 32, "m" * 32
        )

        assert config["oauth2"].get("validate") == validate
        assert config["http"].get("check") == check


class TestLoginGateWarnings:
    """A gate that is off is reported at startup."""

    RULE = "openvpn.commonName == user.username"

    @pytest.mark.parametrize(
        ("groups", "expression", "off"),
        [
            pytest.param("vpn-users", RULE, [], id="both-on"),
            pytest.param("", RULE, ["group gate"], id="no-groups"),
            pytest.param(" , ", RULE, ["group gate"], id="only-separators"),
            pytest.param("vpn-users", "  ", ["login rule"], id="blank-rule"),
            pytest.param("", "", ["group gate", "login rule"], id="both-off"),
        ],
    )
    def test_each_gate_that_is_off_is_warned_of(self, groups, expression, off):
        cfg = Config()
        cfg.oauth2_validate_groups = groups
        cfg.oauth2_validate_expression = expression
        lines: list[str] = []
        sink = oauth2.logger.add(lines.append, level="WARNING", format="{message}")
        try:
            oauth2._report_login_gates(cfg)
        finally:
            oauth2.logger.remove(sink)

        assert [line.split(" is off")[0] for line in lines] == [
            f"OIDC {gate}" for gate in off
        ]


def _capture(monkeypatch, level: str) -> list[str]:
    """Collect lib.oauth2's log lines at one level. Loguru does not reach caplog."""
    captured: list[str] = []
    monkeypatch.setattr(
        oauth2.logger, level, lambda msg, *a, **k: captured.append(str(msg))
    )
    return captured


class TestTlsCertificateCoversServerName:
    """The OIDC callback is served on the server name, so the cert must cover it."""

    @pytest.fixture
    def cert_file(self, tmp_path, issue_cert):
        """Write a real certificate and return its path."""

        def _write(common_name, **kwargs):
            path = tmp_path / "oauth2-tls.pem"
            path.write_bytes(issue_cert(common_name, **kwargs).cert_pem)
            return str(path)

        return _write

    @pytest.mark.parametrize(
        ("common_name", "sans"),
        [
            pytest.param(SERVER_CN, (), id="exact-cn"),
            pytest.param("other.example.test", (SERVER_CN,), id="exact-san"),
            pytest.param("*.example.test", (), id="wildcard-cn"),
            pytest.param("other.example.test", ("*.example.test",), id="wildcard-san"),
        ],
    )
    def test_accepts_a_certificate_covering_the_name(
        self, cert_file, monkeypatch, common_name, sans
    ):
        errors = _capture(monkeypatch, "error")
        oauth2.validate_oauth2_tls_cert(cert_file(common_name, sans=sans), SERVER_CN)
        assert errors == []

    @pytest.mark.parametrize(
        ("common_name", "sans"),
        [
            pytest.param("other.example.test", ("another.example.test",), id="other"),
            pytest.param("*.other.test", ("*.other.test",), id="other-wildcard"),
            # A wildcard covers one label, so it cannot reach a deeper name.
            pytest.param("*.test", ("*.test",), id="wildcard-too-shallow"),
            # With a SAN present the CN counts for nothing, as clients read it.
            pytest.param(SERVER_CN, ("another.example.test",), id="cn-beside-a-san"),
        ],
    )
    def test_refuses_a_certificate_for_another_name(self, cert_file, common_name, sans):
        with pytest.raises(SystemExit) as exc_info:
            oauth2.validate_oauth2_tls_cert(
                cert_file(common_name, sans=sans), SERVER_CN
            )
        assert exc_info.value.code == 1

    def test_refuses_a_missing_certificate(self, tmp_path):
        with pytest.raises(SystemExit) as exc_info:
            oauth2.validate_oauth2_tls_cert(str(tmp_path / "absent.pem"), SERVER_CN)
        assert exc_info.value.code == 1

    def test_refuses_an_expired_certificate(self, cert_file):
        with pytest.raises(SystemExit) as exc_info:
            oauth2.validate_oauth2_tls_cert(
                cert_file(SERVER_CN, valid_days=-1), SERVER_CN
            )
        assert exc_info.value.code == 1

    def test_warns_inside_the_30_day_window(self, cert_file, monkeypatch):
        warnings = _capture(monkeypatch, "warning")
        oauth2.validate_oauth2_tls_cert(cert_file(SERVER_CN, valid_days=10), SERVER_CN)
        assert warnings == ["OAuth2 TLS certificate expires within 30 days"]

    def test_no_warning_with_time_to_spare(self, cert_file, monkeypatch):
        warnings = _capture(monkeypatch, "warning")
        oauth2.validate_oauth2_tls_cert(cert_file(SERVER_CN, valid_days=90), SERVER_CN)
        assert warnings == []


class TestManagementInterface:
    """OAuth2 drives OpenVPN through the management socket of its own listener."""

    MANAGEMENT_UDP = (
        "management /run/vpn/management-udp.sock unix /etc/vpn/management.pwd"
    )

    def test_replaces_stale_directives_on_oauth2_listeners_only(self, tmp_path):
        udp = tmp_path / "server.conf"
        udp.write_text(
            "port 1194\n"
            "management /old.sock unix /old.pwd\n"
            "management-hold\n"
            "auth-user-pass-optional\n"
            "verb 3\n"
        )
        tcp = tmp_path / "server-tcp.conf"
        tcp.write_text("port 1194\nverb 3\n")
        cfg = Config(
            udp_enabled=True,
            oauth2_udp_enabled=True,
            tcp_enabled=True,
            oauth2_tcp_enabled=False,
            server_conf=udp,
            server_tcp_conf=tcp,
        )

        oauth2._configure_oauth2_management(cfg, "management-password")

        lines = udp.read_text().splitlines()
        assert [line for line in lines if line.startswith("management")] == [
            self.MANAGEMENT_UDP,
            "management-client-auth",
        ]
        assert lines.count("auth-user-pass-optional") == 1
        assert "verb 3" in lines
        assert tcp.read_text() == "port 1194\nverb 3\n"

    def test_listener_without_a_config_is_skipped(self, tmp_path):
        cfg = Config(
            udp_enabled=False,
            https_enabled=True,
            oauth2_https_enabled=True,
            server_https_conf=tmp_path / "server-https.conf",
        )
        oauth2._configure_oauth2_management(cfg, "management-password")
        assert not cfg.server_https_conf.exists()

    def test_setup_drops_an_earlier_runs_sockets(self, tmp_path):
        """A leftover pass-through would be asked in place of OpenVPN's own."""
        for name in ("management-udp", "passthrough-udp", "passthrough-tcp"):
            (tmp_path / f"{name}.sock").touch()

        oauth2.setup_oauth2(Config(), run_dir=tmp_path)

        assert list(tmp_path.iterdir()) == []

    def test_only_a_running_listener_is_reported_as_signing_in(
        self, monkeypatch, tmp_path
    ):
        cfg = Config(
            oauth2_udp_enabled=True,
            oauth2_tcp_enabled=True,
            oauth2_tls_cert=str(tmp_path / "absent.crt"),
        )
        infos = _capture(monkeypatch, "info")

        # The absent certificate stops the setup once the listeners are reported.
        with pytest.raises(SystemExit):
            oauth2.setup_oauth2(cfg, run_dir=tmp_path)

        assert {"  UDP: True", "  HTTPS: False", "  TCP: False"} <= set(infos)

    def test_setup_is_a_no_op_without_oauth2(self, monkeypatch, tmp_path):
        """Certificate-only authentication generates nothing."""
        cfg = Config()
        infos = _capture(monkeypatch, "info")
        oauth2.setup_oauth2(cfg, run_dir=tmp_path)
        assert infos == [
            "OIDC SSO disabled on all listeners (certificate-only authentication)"
        ]
