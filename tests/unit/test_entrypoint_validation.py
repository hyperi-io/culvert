#  Project:      culvert
#  File:         test_entrypoint_validation.py
#  Purpose:      Test entrypoint input validation
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Unit tests for entrypoint.py validation functions."""

import importlib

import pytest
from lib.config import (
    Config,
    ValidationError,
    validate_cidr_routes,
    validate_hostname,
    validate_ipv4,
    validate_port,
)


class TestMainValidatesBeforeRun:
    """main('server') must validate config before starting the server."""

    @pytest.mark.parametrize(
        ("loads", "expected"),
        [
            pytest.param(
                True, ["marked", "load", "clear", "validate", "run"], id="starts"
            ),
            # The old interface is gone before settings that may never load.
            pytest.param(False, ["marked", "load"], id="settings-do-not-load"),
        ],
    )
    def test_server_command_validates_then_runs(self, monkeypatch, loads, expected):
        entrypoint = importlib.import_module("entrypoint")

        calls = []
        cfg = Config(server_cn="vpn.example.com", protocol="wireguard")

        def load(cls):
            calls.append("load")
            if not loads:
                raise SystemExit(1)
            return cfg

        monkeypatch.setattr(entrypoint.Config, "from_settings", classmethod(load))
        monkeypatch.setattr(cfg, "validate", lambda: calls.append("validate"))
        monkeypatch.setattr(entrypoint, "run_server", lambda c: calls.append("run"))
        monkeypatch.setattr(
            entrypoint, "remove_marked_interface", lambda: calls.append("marked")
        )
        monkeypatch.setattr(
            entrypoint, "remove_leftover_interface", lambda c: calls.append("clear")
        )
        monkeypatch.setattr("sys.argv", ["entrypoint", "server"])

        if loads:
            entrypoint.main()
        else:
            with pytest.raises(SystemExit):
                entrypoint.main()
        # A start that fails validation must not leave an old interface serving.
        assert calls == expected


class TestServerStartMetrics:
    """What run_server leaves for the session counts and the metrics gauges."""

    def test_old_status_files_go_and_each_tunnel_is_given_its_room(
        self, monkeypatch, tmp_path, manager
    ):
        entrypoint = importlib.import_module("entrypoint")
        # The fixture puts pytest's signal handlers back afterwards.
        monkeypatch.setattr(entrypoint, "ProcessManager", lambda: manager)
        stale = tmp_path / "status-tcp.log"
        stale.write_text("CLIENT_LIST\told\n", encoding="utf-8")
        monkeypatch.setattr("lib.metrics.OPENVPN_STATUS_FILES", {str(stale): "tcp"})
        # Everything that touches the host: only what run_server passes on is read.
        for name in (
            "set_children",
            "setup_directories",
            "setup_log_rotation",
            "start_log_rotation",
            "setup_network",
            "setup_routing_control",
            "setup_forward_guards",
            "init_pki",
            "ensure_crl_readable",
            "configure_stunnel",
            "configure_servers",
            "use_rendered_status_files",
            "setup_scripts",
            "auto_generate_clients",
            "setup_oauth2",
            "set_protocol",
            "start_observability",
            "RevocationCheck",
            "start_crl_refresh",
        ):
            monkeypatch.setattr(entrypoint, name, lambda *a, **k: ())
        given = {}
        monkeypatch.setattr(
            entrypoint,
            "start_server",
            lambda *a, **k: given.update(stale_at_start=stale.exists()),
        )
        monkeypatch.setattr(entrypoint, "init_metrics", lambda *a, **k: given.update(k))
        cfg = Config(
            server_cn="vpn.example.com",
            tcp_enabled=True,
            max_clients=20,
            metrics_enabled=True,
        )

        entrypoint.run_server(cfg)

        assert given["capacity"] == {"udp": 20, "tcp": 20}
        assert given["stale_at_start"] is False


class TestToolCommands:
    """The container's commands that hand over to a tool, or only set up the PKI."""

    @pytest.mark.parametrize(
        "argv",
        [
            ["generate-client", "--name", "alice"],
            ["generate-client", "--status"],
            ["revoke-client", "--protocol", "wireguard", "alice"],
            ["update-crl"],
        ],
        ids=lambda argv: " ".join(argv),
    )
    def test_a_tool_gets_its_arguments_as_given(self, monkeypatch, argv):
        entrypoint = importlib.import_module("entrypoint")
        ran = []
        monkeypatch.setattr(entrypoint.sys, "argv", ["/entrypoint.py", *argv])
        monkeypatch.setattr(entrypoint.os, "execvp", lambda *a: ran.append(a))

        entrypoint.main()

        tool = f"/usr/local/bin/{argv[0]}"
        assert ran == [(tool, [tool, *argv[1:]])]

    @pytest.mark.parametrize(
        ("setting", "value", "said"),
        [
            pytest.param("CULVERT_PKI_MODE", "extern", "CULVERT_PKI_MODE", id="mode"),
            pytest.param("CULVERT_KEY_TYPE", "dsa", "CULVERT_KEY_TYPE", id="key-type"),
            pytest.param("CULVERT_PKI_MODE", "local", None, id="good"),
            # A server setting init-pki-only never reads.
            pytest.param("CULVERT_UDP_PORT", "0", None, id="unrelated"),
        ],
    )
    def test_init_pki_only_checks_the_pki_settings_alone(
        self, monkeypatch, clean_env, setting, value, said
    ):
        """A mistyped mode would otherwise mint a CA of its own."""
        from scalo.logger import logger

        entrypoint = importlib.import_module("entrypoint")
        made = []
        monkeypatch.setattr(entrypoint.sys, "argv", ["/entrypoint.py", "init-pki-only"])
        monkeypatch.setattr(entrypoint.scalo.logger, "setup", lambda **kwargs: None)
        monkeypatch.setattr(entrypoint, "setup_directories", lambda cfg: None)
        monkeypatch.setattr(entrypoint, "init_pki", made.append)
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv(setting, value)
        lines: list[str] = []
        sink = logger.add(lines.append, level="ERROR", format="{message}")
        try:
            if said:
                with pytest.raises(SystemExit) as stopped:
                    entrypoint.main()
                assert stopped.value.code == 1
            else:
                entrypoint.main()
        finally:
            logger.remove(sink)

        assert len(made) == (said is None)
        assert said is None or any(said in line for line in lines), lines


class TestValidateIPv4:
    """Tests for IPv4 address validation."""

    def test_valid_ipv4(self):
        """Valid IPv4 addresses pass validation."""
        valid_ips = ["1.1.1.1", "192.168.1.1", "10.0.0.1", "255.255.255.255"]
        for ip in valid_ips:
            validate_ipv4(ip, "TEST_IP")  # Should not raise

    def test_invalid_ipv4(self):
        """Invalid IPv4 addresses raise ValidationError."""
        invalid_ips = ["256.1.1.1", "1.2.3", "not.an.ip", "1.2.3.4.5"]
        for ip in invalid_ips:
            with pytest.raises(ValidationError):
                validate_ipv4(ip, "TEST_IP")

    def test_empty_ipv4_allowed(self):
        """Empty string is allowed (optional field)."""
        validate_ipv4("", "TEST_IP")  # Should not raise


class TestValidatePort:
    """Tests for port number validation."""

    def test_valid_ports(self):
        """Valid port numbers pass validation."""
        valid_ports = [1, 80, 443, 1194, 65535]
        for port in valid_ports:
            validate_port(port, "TEST_PORT")  # Should not raise

    def test_port_zero_invalid(self):
        """Port 0 is invalid."""
        with pytest.raises(ValidationError):
            validate_port(0, "TEST_PORT")

    def test_negative_port_invalid(self):
        """Negative port numbers are invalid."""
        with pytest.raises(ValidationError):
            validate_port(-1, "TEST_PORT")

    def test_port_above_65535_invalid(self):
        """Port numbers above 65535 are invalid."""
        with pytest.raises(ValidationError):
            validate_port(65536, "TEST_PORT")


class TestValidateHostname:
    """Tests for hostname/FQDN validation."""

    def test_valid_hostnames(self):
        """Valid hostnames pass validation."""
        valid_hostnames = [
            "localhost",
            "example.com",
            "vpn.example.com",
            "my-host.example.co.uk",
            "host123.test.com",
        ]
        for hostname in valid_hostnames:
            validate_hostname(hostname, "TEST_HOSTNAME")  # Should not raise

    def test_invalid_hostnames(self):
        """Invalid hostnames raise ValidationError."""
        invalid_hostnames = [
            "",
            "-invalid.com",
            "invalid-.com",
            "inva lid.com",
            ".startwithdot.com",
        ]
        for hostname in invalid_hostnames:
            with pytest.raises(ValidationError):
                validate_hostname(hostname, "TEST_HOSTNAME")


class TestValidateCidrRoutes:
    """Tests for CIDR route validation."""

    def test_valid_cidr_routes(self):
        """Valid CIDR routes pass validation."""
        valid_routes = [
            "10.0.0.0/8",
            "192.168.1.0/24",
            "10.0.0.0/16,172.16.0.0/12",
            "192.168.100.0/24, 10.0.0.0/8",  # With spaces
        ]
        for routes in valid_routes:
            validate_cidr_routes(routes, "TEST_ROUTES")  # Should not raise

    def test_invalid_cidr_routes(self):
        """Invalid CIDR routes raise ValidationError."""
        # Note: "10.0.0.0" without prefix is valid (becomes /32)
        invalid_routes = [
            "10.0.0.0/33",  # Invalid prefix (> 32)
            "256.0.0.0/8",  # Invalid IP
            "not-a-cidr",
        ]
        for routes in invalid_routes:
            with pytest.raises(ValidationError):
                validate_cidr_routes(routes, "TEST_ROUTES")

    def test_empty_cidr_allowed(self):
        """Empty string is allowed (no routes)."""
        validate_cidr_routes("", "TEST_ROUTES")  # Should not raise
