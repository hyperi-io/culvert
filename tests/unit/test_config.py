#  Project:      culvert
#  File:         test_config.py
#  Purpose:      Tests for lib/config.py Config.from_settings()
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Unit tests for Config.from_settings() using CULVERT_* env prefix."""

import re
from contextlib import nullcontext
from pathlib import Path

import pytest
import yaml
from lib.config import Config, endpoint_inside_zone, openvpn_listeners


class TestConfigDefaults:
    """Config.from_settings() with no env vars produces sane defaults."""

    def test_default_server_cn_empty(self, clean_env):
        """server_cn has no default - must be explicitly configured."""
        cfg = Config.from_settings()
        assert cfg.server_cn == ""

    def test_default_ca_cn_generic(self, clean_env):
        """With no org_name, ca_cn derives to generic 'VPN CA'."""
        cfg = Config.from_settings()
        assert cfg.ca_cn == "VPN CA"

    def test_ca_cn_derived_from_org_name(self, clean_env, monkeypatch):
        """org_name='Acme' -> ca_cn='Acme VPN CA'."""
        monkeypatch.setenv("CULVERT_ORG_NAME", "Acme")
        cfg = Config.from_settings()
        assert cfg.ca_cn == "Acme VPN CA"

    def test_explicit_ca_cn_wins_over_derivation(self, clean_env, monkeypatch):
        """Explicit ca_cn overrides org_name derivation."""
        monkeypatch.setenv("CULVERT_ORG_NAME", "Acme")
        monkeypatch.setenv("CULVERT_CA_CN", "Custom Name CA")
        cfg = Config.from_settings()
        assert cfg.ca_cn == "Custom Name CA"

    def test_empty_ca_cn_still_derives_from_org_name(self, clean_env, monkeypatch):
        """An empty ca_cn must not defeat the org_name derivation.

        docker-compose.yaml passes CULVERT_CA_CN through as an empty string so
        an operator can rely on CULVERT_ORG_NAME alone. If empty were treated
        as "set", the documented ORG_NAME behaviour would silently do nothing.
        """
        monkeypatch.setenv("CULVERT_ORG_NAME", "Acme")
        monkeypatch.setenv("CULVERT_CA_CN", "")
        cfg = Config.from_settings()
        assert cfg.ca_cn == "Acme VPN CA"

    def test_default_stunnel_cert_empty(self, clean_env):
        """stunnel_cert has no default."""
        cfg = Config.from_settings()
        assert cfg.stunnel_cert == ""

    def test_default_stunnel_key_empty(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.stunnel_key == ""

    def test_default_protocol(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.protocol == "openvpn"

    def test_default_pki_mode(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.pki_mode == "local"

    def test_default_key_type(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.key_type == "ec"

    def test_default_key_size(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.key_size == "secp384r1"

    def test_default_udp_enabled(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.udp_enabled is True

    def test_default_tcp_disabled(self, clean_env):
        """Default is OpenVPN UDP-only. TCP is opt-in."""
        cfg = Config.from_settings()
        assert cfg.tcp_enabled is False

    def test_default_https_disabled(self, clean_env):
        """HTTPS/stunnel listener is opt-in."""
        cfg = Config.from_settings()
        assert cfg.https_enabled is False

    def test_default_udp_port(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.udp_port == 1194

    def test_default_dns(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.dns1 == "1.1.1.1"
        assert cfg.dns2 == "1.0.0.1"

    def test_default_wg_port(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.wg_port == 51820

    def test_default_metrics_disabled(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.metrics_enabled is False

    def test_default_otel_disabled(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.otel_enabled is False

    def test_default_metrics_addr(self, clean_env):
        """One observability listener on the conventional 9090 bind."""
        cfg = Config.from_settings()
        assert cfg.metrics_addr == "0.0.0.0:9090"

    def test_default_secrets_provider_empty(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.secrets_provider == ""

    def test_default_oauth2_disabled(self, clean_env):
        cfg = Config.from_settings()
        assert cfg.oauth2_enabled is False


class TestConfigEnvOverride:
    """Config.from_settings() reads CULVERT_* env vars."""

    def test_server_cn_override(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.test.io")
        cfg = Config.from_settings()
        assert cfg.server_cn == "vpn.test.io"

    def test_protocol_override(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_PROTOCOL", "both")
        cfg = Config.from_settings()
        assert cfg.protocol == "both"

    def test_udp_port_override(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_UDP_PORT", "11940")
        cfg = Config.from_settings()
        assert cfg.udp_port == 11940

    def test_dns_override(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_DNS1", "8.8.8.8")
        monkeypatch.setenv("CULVERT_DNS2", "8.8.4.4")
        cfg = Config.from_settings()
        assert cfg.dns1 == "8.8.8.8"
        assert cfg.dns2 == "8.8.4.4"

    def test_bool_override(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_METRICS_ENABLED", "true")
        cfg = Config.from_settings()
        assert cfg.metrics_enabled is True

    def test_wg_network_override(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_WG_NETWORK", "10.100.0.0/16")
        cfg = Config.from_settings()
        assert cfg.wg_network == "10.100.0.0/16"

    def test_otel_fields(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_OTEL_ENABLED", "true")
        monkeypatch.setenv("CULVERT_OTEL_ENDPOINT", "localhost:4317")
        monkeypatch.setenv("CULVERT_OTEL_PROTOCOL", "http")
        cfg = Config.from_settings()
        assert cfg.otel_enabled is True
        assert cfg.otel_endpoint == "localhost:4317"
        assert cfg.otel_protocol == "http"

    def test_secrets_provider_override(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "openbao")
        monkeypatch.setenv(
            "CULVERT_SECRETS_OPENBAO_ADDRESS",
            "https://bao.example.com:8200",
        )
        cfg = Config.from_settings()
        assert cfg.secrets_provider == "openbao"
        assert cfg.secrets_openbao_address == "https://bao.example.com:8200"

    def test_tc_key_path_override(self, clean_env, monkeypatch):
        """A shared tls-crypt-v2 key is what lets more than one server serve."""
        monkeypatch.setenv("CULVERT_SECRETS_TC_KEY_PATH", "secret/culvert/tc")
        cfg = Config.from_settings()
        assert cfg.secrets_tc_key_path == "secret/culvert/tc"

    def test_tc_key_path_defaults_empty(self, clean_env):
        """Unset means each server mints its own - fine for a single server."""
        cfg = Config.from_settings()
        assert cfg.secrets_tc_key_path == ""


class TestSharedWireGuardPaths:
    """One setting without the other would share half an identity."""

    @pytest.mark.parametrize(
        ("protocol", "mode", "key", "peers", "shared", "valid"),
        [
            pytest.param("wireguard", "external", "", "", False, True, id="unset"),
            pytest.param("wireguard", "external", "k", "p", True, True, id="both"),
            pytest.param("wireguard", "external", "k", "", False, False, id="key"),
            pytest.param("both", "external", "", "p", False, False, id="peers"),
            pytest.param("wireguard", "local", "k", "p", False, False, id="local"),
            pytest.param("openvpn", "external", "k", "", False, True, id="no-wg"),
        ],
    )
    def test_the_pair(
        self, clean_env, monkeypatch, protocol, mode, key, peers, shared, valid
    ):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_PROTOCOL", protocol)
        monkeypatch.setenv("CULVERT_PKI_MODE", mode)
        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "file")
        for name in ("CA_CERT", "SERVER_CERT", "SERVER_KEY"):
            monkeypatch.setenv(f"CULVERT_SECRETS_{name}_PATH", name)
        monkeypatch.setenv("CULVERT_SECRETS_WG_SERVER_KEY_PATH", key)
        monkeypatch.setenv("CULVERT_SECRETS_WG_PEERS_PATH", peers)
        cfg = Config.from_settings()
        assert cfg.wg_shared_identity is shared
        with nullcontext() if valid else pytest.raises(SystemExit):
            cfg.validate()


class TestDrainSeconds:
    """The SIGTERM drain fits the 30 s grace period with the children's stop."""

    @pytest.mark.parametrize(
        ("value", "want", "valid"),
        [
            pytest.param(None, 10, True, id="default"),
            pytest.param("0", 0, True, id="no_drain"),
            pytest.param("25", 25, True, id="longer"),
            pytest.param("-1", -1, False, id="negative"),
        ],
    )
    def test_drain_seconds(self, clean_env, monkeypatch, value, want, valid):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_HTTPS_ENABLED", "false")
        if value is not None:
            monkeypatch.setenv("CULVERT_DRAIN_SECONDS", value)
        cfg = Config.from_settings()
        assert cfg.drain_seconds == want
        with nullcontext() if valid else pytest.raises(SystemExit):
            cfg.validate()

    @pytest.mark.parametrize(
        ("value", "want", "valid"),
        [
            pytest.param(None, 60, True, id="default"),
            pytest.param("0", 0, True, id="off"),
            pytest.param("5", 5, True, id="shorter"),
            pytest.param("-1", -1, False, id="negative"),
        ],
    )
    def test_crl_poll_seconds(self, clean_env, monkeypatch, value, want, valid):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_HTTPS_ENABLED", "false")
        if value is not None:
            monkeypatch.setenv("CULVERT_CRL_POLL_SECONDS", value)
        cfg = Config.from_settings()
        assert cfg.crl_poll_seconds == want
        with nullcontext() if valid else pytest.raises(SystemExit):
            cfg.validate()

    @pytest.mark.parametrize(
        ("value", "want", "valid"),
        [
            pytest.param(None, 24, True, id="default"),
            pytest.param("0", 0, True, id="off"),
            pytest.param("1", 1, True, id="hourly"),
            pytest.param("-1", -1, False, id="negative"),
        ],
    )
    def test_crl_refresh_hours(self, clean_env, monkeypatch, value, want, valid):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_HTTPS_ENABLED", "false")
        if value is not None:
            monkeypatch.setenv("CULVERT_CRL_REFRESH_HOURS", value)
        cfg = Config.from_settings()
        assert cfg.crl_refresh_hours == want
        with nullcontext() if valid else pytest.raises(SystemExit):
            cfg.validate()


class TestConfigNetworkProfiles:
    """Tuning is data, carried by a profile YAML -- see TestShippedProfiles."""

    def test_default_profile_buffers(self, clean_env):
        """Default profile uses 0 buffers (OS auto-tuning)."""
        cfg = Config.from_settings()
        assert cfg.sndbuf == 0
        assert cfg.rcvbuf == 0

    def test_default_profile_mtu(self, clean_env):
        """Default profile uses 1500 MTU."""
        cfg = Config.from_settings()
        assert cfg.tun_mtu == 1500
        assert cfg.mssfix == 1450

    def test_explicit_tuning_is_read_through(self, clean_env, monkeypatch):
        """Explicit CULVERT_* tuning vars are honoured directly."""
        monkeypatch.setenv("CULVERT_WG_MTU", "1280")
        monkeypatch.setenv("CULVERT_MSSFIX", "1400")
        cfg = Config.from_settings()
        assert cfg.wg_mtu == 1280
        assert cfg.mssfix == 1400


class TestConfigOAuth2Inheritance:
    """Per-listener OAuth2 inherits from global setting."""

    def test_global_enables_all(self, clean_env, monkeypatch):
        """Global CULVERT_OAUTH2_ENABLED enables all listeners."""
        monkeypatch.setenv("CULVERT_OAUTH2_ENABLED", "true")
        cfg = Config.from_settings()
        assert cfg.oauth2_udp_enabled is True
        assert cfg.oauth2_tcp_enabled is True
        assert cfg.oauth2_https_enabled is True

    def test_per_listener_override(self, clean_env, monkeypatch):
        """Per-listener OAuth2 can override global."""
        monkeypatch.setenv("CULVERT_OAUTH2_ENABLED", "true")
        monkeypatch.setenv("CULVERT_OAUTH2_UDP_ENABLED", "false")
        cfg = Config.from_settings()
        assert cfg.oauth2_udp_enabled is False
        assert cfg.oauth2_tcp_enabled is True
        assert cfg.oauth2_https_enabled is True

    def test_all_disabled_by_default(self, clean_env):
        """All listeners disabled when global OAuth2 not set."""
        cfg = Config.from_settings()
        assert cfg.oauth2_udp_enabled is False
        assert cfg.oauth2_tcp_enabled is False
        assert cfg.oauth2_https_enabled is False


class TestConfigMaxClients:
    """max_clients: None = auto-detect, explicit int kept."""

    def test_max_clients_auto_when_unset(self, clean_env):
        cfg = Config.from_settings()
        # When not set, max_clients starts as None then
        # __post_init__ auto-calculates to an int >= 10
        assert isinstance(cfg.max_clients, int)
        assert cfg.max_clients >= 10

    @pytest.mark.parametrize(
        ("files", "cores"),
        [
            pytest.param({}, 4, id="no-quota"),
            pytest.param({"cpu.max": "max 100000"}, 4, id="v2-unlimited"),
            pytest.param({"cpu.max": "50000 100000"}, 1, id="v2-half-a-core"),
            pytest.param({"cpu.max": "250000 100000"}, 3, id="v2-rounds-up"),
            pytest.param({"cpu.max": "1600000 100000"}, 4, id="v2-above-the-host"),
            pytest.param(
                {"cpu/cpu.cfs_quota_us": "-1", "cpu/cpu.cfs_period_us": "100000"},
                4,
                id="v1-unlimited",
            ),
            pytest.param(
                {"cpu/cpu.cfs_quota_us": "1600000", "cpu/cpu.cfs_period_us": "100000"},
                4,
                id="v1-above-the-host",
            ),
        ],
    )
    def test_the_limit_counts_the_smaller_of_the_quota_and_the_cpus(
        self, clean_env, monkeypatch, tmp_path, files, cores
    ):
        """On a 4-CPU host with RAM to spare, each core is 64 clients."""
        for name, content in ({"memory.max": str(64 * 1024**3)} | files).items():
            path = tmp_path / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(f"{content}\n", encoding="utf-8")
        monkeypatch.setattr("lib.config.CGROUP_DIR", tmp_path)
        monkeypatch.setattr("os.cpu_count", lambda: 4)
        assert Config.from_settings().max_clients == cores * 64

    def test_max_clients_explicit(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_MAX_CLIENTS", "50")
        cfg = Config.from_settings()
        assert cfg.max_clients == 50

    @pytest.mark.parametrize("value", ["auto", " AUTO ", ""])
    def test_max_clients_auto_string(self, clean_env, monkeypatch, value):
        """An empty value is unset, as compose passes a bare name it has no value for.

        Read as 0, it renders max-clients 0, and OpenVPN refuses to start.
        """
        monkeypatch.setenv("CULVERT_MAX_CLIENTS", value)
        cfg = Config.from_settings()
        assert isinstance(cfg.max_clients, int)
        assert cfg.max_clients >= 10


class TestProfileLoader:
    """Tests for CULVERT_PROFILE loading."""

    def test_no_profile_uses_defaults(self, clean_env):
        """With no profile set, generic defaults apply."""
        cfg = Config.from_settings()
        assert cfg.server_cn == ""  # new generic default

    def test_profile_absolute_path_loads(self, clean_env, monkeypatch, tmp_path):
        """Profile at absolute path overrides defaults."""
        profile = tmp_path / "site.yaml"
        profile.write_text("server_cn: vpn.my-org.example\n")
        monkeypatch.setenv("CULVERT_PROFILE", str(profile))
        cfg = Config.from_settings()
        assert cfg.server_cn == "vpn.my-org.example"

    def test_env_var_overrides_profile(self, clean_env, monkeypatch, tmp_path):
        """Explicit env var wins over profile value."""
        profile = tmp_path / "site.yaml"
        profile.write_text("server_cn: from-profile.example\n")
        monkeypatch.setenv("CULVERT_PROFILE", str(profile))
        monkeypatch.setenv("CULVERT_SERVER_CN", "from-env.example")
        cfg = Config.from_settings()
        assert cfg.server_cn == "from-env.example"

    def test_missing_profile_exits(self, clean_env, monkeypatch):
        """Non-existent profile path exits with clear error."""
        import pytest

        monkeypatch.setenv(
            "CULVERT_PROFILE",
            "/nonexistent/profile.yaml",
        )
        with pytest.raises(SystemExit):
            Config.from_settings()

    def test_profile_unknown_key_ignored(self, clean_env, monkeypatch, tmp_path):
        """Unknown keys in profile silently ignored (Dynaconf)."""
        profile = tmp_path / "site.yaml"
        profile.write_text(
            "server_cn: vpn.example.com\nunknown_field: should_not_crash\n"
        )
        monkeypatch.setenv("CULVERT_PROFILE", str(profile))
        cfg = Config.from_settings()
        assert cfg.server_cn == "vpn.example.com"

    def test_profile_relative_path_loads(self, clean_env, monkeypatch, tmp_path):
        """A RELATIVE profile path resolves against cwd and its values load.

        Regression: get_config() rebases a relative path onto its own
        config_dir and silently drops it. config.py must resolve to
        absolute first so a relative CULVERT_PROFILE actually applies.
        """
        (tmp_path / "site.yaml").write_text("server_cn: vpn.rel.example\n")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("CULVERT_PROFILE", "site.yaml")
        cfg = Config.from_settings()
        assert cfg.server_cn == "vpn.rel.example"

    @pytest.mark.parametrize(
        ("setting", "value"),
        [
            pytest.param("key_size", "4096", id="rsa-key-size"),
            pytest.param("wg_https_tunnel_path_prefix", "123456", id="digits"),
            pytest.param("wg_https_tunnel_path_prefix", "007", id="leading-zero"),
            pytest.param("client_download_token", "0042", id="token"),
            pytest.param("oauth2_client_secret", "true", id="a-word-for-true"),
        ],
    )
    def test_a_text_setting_from_the_env_stays_text(
        self, clean_env, monkeypatch, setting, value
    ):
        """scalo types an env value, and a secret of digits is not a number."""
        monkeypatch.setenv(f"CULVERT_{setting.upper()}", value)
        assert getattr(Config.from_settings(), setting) == value

    @pytest.mark.parametrize(
        ("line", "setting", "value"),
        [
            pytest.param(
                "oauth2_validate_groups: [vpn, admins]",
                "oauth2_validate_groups",
                "vpn,admins",
                id="a-list",
            ),
            pytest.param(
                "external_endpoint: [2001:db8::1]",
                "external_endpoint",
                "[2001:db8::1]",
                id="unquoted-ipv6",
            ),
            pytest.param(
                "oauth2_client_id: 42", "oauth2_client_id", "42", id="a-number"
            ),
        ],
    )
    def test_a_text_setting_from_a_profile_is_text(
        self, clean_env, monkeypatch, tmp_path, line, setting, value
    ):
        profile = tmp_path / "site.yaml"
        profile.write_text(f"{line}\n")
        monkeypatch.setenv("CULVERT_PROFILE", str(profile))
        assert getattr(Config.from_settings(), setting) == value


class TestShippedProfiles:
    """Regression lock: every shipped opinionated profile loads + validates."""

    def _load(self, monkeypatch, name, extra_env=None):
        from pathlib import Path

        project_root = Path(__file__).resolve().parents[2]
        monkeypatch.setenv(
            "CULVERT_PROFILE", str(project_root / "profiles" / f"{name}.yaml")
        )
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        for k, v in (extra_env or {}).items():
            monkeypatch.setenv(k, v)
        cfg = Config.from_settings()
        cfg.validate()
        return cfg

    def test_home(self, clean_env, monkeypatch):
        cfg = self._load(monkeypatch, "home")
        assert cfg.protocol == "openvpn"
        assert cfg.full_tunnel is False
        assert cfg.push_routes == "192.168.1.0/24"

    def test_default(self, clean_env, monkeypatch):
        cfg = self._load(monkeypatch, "default")
        assert cfg.mssfix == 1420
        assert cfg.wg_mtu == 1420
        # CNSA-compliant: AES-256-GCM leads.
        assert cfg.data_ciphers.split(":")[0] == "AES-256-GCM"

    def test_mobile(self, clean_env, monkeypatch):
        cfg = self._load(monkeypatch, "mobile")
        assert cfg.tun_mtu == 1400
        assert cfg.wg_mtu == 1280
        # Informed opt-in: ChaCha20 leads (leaves CNSA), AES-256-GCM still offered.
        assert cfg.data_ciphers == "CHACHA20-POLY1305:AES-256-GCM"

    @pytest.mark.parametrize(
        "ciphers", ["AES-256-GCM", "AES-256-GCM:?CHACHA20-POLY1305", "aes-256-gcm"]
    )
    def test_data_ciphers_forms_openvpn_takes(self, clean_env, monkeypatch, ciphers):
        """A ? marks a cipher optional, which OpenVPN 2.7 accepts."""
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_DATA_CIPHERS", ciphers)
        exited, errors = _validate_capturing(Config.from_settings())
        assert not exited, errors

    def test_default_data_ciphers_is_the_compliant_default(self, clean_env):
        """With no profile, the data channel offers AES-256-GCM alone."""
        cfg = Config.from_settings()
        assert cfg.data_ciphers == "AES-256-GCM"

    def test_corporate(self, clean_env, monkeypatch):
        cfg = self._load(
            monkeypatch,
            "corporate",
            {
                "CULVERT_OAUTH2_ISSUER": "https://issuer.example.com",
                "CULVERT_OAUTH2_CLIENT_ID": "id",
                "CULVERT_OAUTH2_CLIENT_SECRET": "sec",
                "CULVERT_OAUTH2_TLS_CERT": "/etc/hosts",
                "CULVERT_OAUTH2_TLS_KEY": "/etc/hosts",
            },
        )
        assert cfg.tcp_enabled is True
        assert cfg.oauth2_enabled is True
        assert cfg.oauth2_validate_groups == "vpn-users"
        # The IdP login must be the person the certificate was issued to.
        assert cfg.oauth2_validate_expression == (
            "auth.mode == 'non-interactive' || (has(token.claims.preferred_username)"
            " && openvpn.commonName == user.username)"
        )
        assert cfg.oauth2_check_ipaddr is False

    @pytest.mark.parametrize(
        ("key", "shipped"),
        [
            ("oauth2_validate_groups", "vpn-users"),
            ("oauth2_validate_expression", "auth.mode"),
        ],
    )
    def test_a_local_file_empties_a_corporate_gate_and_an_empty_env_var_does_not(
        self, clean_env, monkeypatch, tmp_path, key, shipped
    ):
        """scalo reads an empty env var as unset, so the profile's value stays."""
        profile = tmp_path / "corporate.yaml"
        source = Path(__file__).resolve().parents[2] / "profiles" / "corporate.yaml"
        profile.write_bytes(source.read_bytes())
        monkeypatch.setenv("CULVERT_PROFILE", str(profile))
        monkeypatch.setenv(f"CULVERT_{key.upper()}", "")
        assert getattr(Config.from_settings(), key).startswith(shipped)

        local = tmp_path / "corporate.local.yaml"
        local.write_text(f'{key}: ""\n', encoding="utf-8")
        assert getattr(Config.from_settings(), key) == ""

    @pytest.mark.parametrize(
        "key",
        ["client_isolation", "block_link_local", "oauth2_validate_groups", "udp_port"],
    )
    def test_a_key_with_no_value_stops_the_start(
        self, clean_env, monkeypatch, tmp_path, key
    ):
        """YAML reads it as null, which would read as False."""
        profile = tmp_path / "site.yaml"
        profile.write_text(f"{key}:\n", encoding="utf-8")
        monkeypatch.setenv("CULVERT_PROFILE", str(profile))
        with pytest.raises(SystemExit):
            Config.from_settings()

    def test_travel(self, clean_env, monkeypatch):
        cfg = self._load(
            monkeypatch,
            "travel",
            {
                "CULVERT_STUNNEL_CERT": "/etc/hosts",
                "CULVERT_STUNNEL_KEY": "/etc/hosts",
            },
        )
        assert cfg.protocol == "both"
        assert cfg.https_enabled is True
        assert cfg.wg_https_tunnel_enabled is True
        assert cfg.wg_mtu == 1280
        assert cfg.tun_mtu == 1400

    def test_edge_fleet(self, clean_env, monkeypatch):
        cfg = self._load(monkeypatch, "edge-fleet")
        assert cfg.routing_control_enabled is True
        assert cfg.client_isolation is True
        assert cfg.udp_network == "100.64.0.0"
        assert cfg.allowed_destinations == "10.20.0.0/16"
        assert cfg.downstream_admin_cidrs == "10.10.0.0/16"
        assert cfg.log_mode == "stdout"


_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_COMPOSE_DEFAULTED = re.compile(r"^\$\{(?P<name>\w+):-(?P<default>.*)\}$")
_ENV_FILE_LINE = re.compile(r'^(?P<name>[A-Z0-9_]+)="(?P<value>.*)"$')
# Compose owns these: every deployment names its own server, and the TLS pair
# lives on the volume only docker-compose.yaml mounts.
_COMPOSE_OWNED = {"server_cn", "stunnel_cert", "stunnel_key"}


def _env_example() -> dict[str, str]:
    """The settings `cp .env.example .env` hands docker compose."""
    text = (_PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    matches = (_ENV_FILE_LINE.match(line) for line in text.splitlines())
    return {m["name"]: m["value"] for m in matches if m}


def _compose_environment(env_file: dict[str, str]) -> dict[str, str]:
    """The CULVERT_* environment docker-compose.yaml gives the server container.

    Resolved as compose does: a bare entry passes through only when set, and
    `${VAR:-default}` falls back to the default when VAR is unset or empty.
    """
    compose = yaml.safe_load(
        (_PROJECT_ROOT / "docker-compose.yaml").read_text(encoding="utf-8")
    )
    resolved: dict[str, str] = {}
    for entry in compose["services"]["openvpn"]["environment"]:
        name, sep, value = entry.partition("=")
        if not name.startswith("CULVERT_") or name == "CULVERT_PROFILE":
            continue
        if not sep:
            if name in env_file:
                resolved[name] = env_file[name]
            continue
        if defaulted := _COMPOSE_DEFAULTED.match(value):
            value = env_file.get(defaulted["name"]) or defaulted["default"]
        resolved[name] = value
    return resolved


class TestComposeDefersToProfiles:
    """docker-compose.yaml and .env.example must not override a profile.

    A setting the operator never chose that reaches the container as an env
    var beats the profile, so `CULVERT_PROFILE=corporate` would run with OIDC
    off and `edge-fleet` without routing control.
    """

    @pytest.mark.parametrize("env_file", ["none", ".env.example"])
    @pytest.mark.parametrize(
        "profile", sorted(p.stem for p in (_PROJECT_ROOT / "profiles").glob("*.yaml"))
    )
    def test_every_profile_setting_survives_compose(
        self, clean_env, monkeypatch, profile, env_file
    ):
        path = _PROJECT_ROOT / "profiles" / f"{profile}.yaml"
        keys = set(yaml.safe_load(path.read_text(encoding="utf-8"))) - _COMPOSE_OWNED
        monkeypatch.setenv("CULVERT_PROFILE", str(path))
        expected = Config.from_settings()

        dotenv = _env_example() if env_file == ".env.example" else {}
        for name, value in _compose_environment(dotenv).items():
            monkeypatch.setenv(name, value)
        actual = Config.from_settings()

        overridden = {
            key: (getattr(expected, key), getattr(actual, key))
            for key in sorted(keys)
            if getattr(expected, key) != getattr(actual, key)
        }
        assert not overridden, (
            f"compose overrides profiles/{profile}.yaml (profile, container): "
            f"{overridden}"
        )


class TestStunnelValidation:
    """HTTPS listener requires stunnel cert/key."""

    @pytest.mark.parametrize(
        ("value", "prefixes", "valid"),
        [
            ("", [], True),
            ("k3y_Ab.9~-", ["k3y_Ab.9~-"], True),
            (" new , old ", ["new", "old"], True),
            ("a/b", ["a/b"], False),
            ("new,,old", ["new", "", "old"], False),
            ("sp ace", ["sp ace"], False),
            ("café", ["café"], False),
        ],
        ids=[
            "unset",
            "unreserved",
            "rollover",
            "slash",
            "empty-entry",
            "space",
            "non-ascii",
        ],
    )
    def test_wg_https_tunnel_path_prefix(
        self, clean_env, monkeypatch, value, prefixes, valid
    ):
        """Each prefix must be one unencoded path segment."""
        monkeypatch.setenv("CULVERT_PROTOCOL", "wireguard")
        monkeypatch.setenv("CULVERT_WG_HTTPS_TUNNEL_ENABLED", "true")
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_STUNNEL_CERT", "/path/to/fullchain.pem")
        monkeypatch.setenv("CULVERT_STUNNEL_KEY", "/path/to/server.key")
        monkeypatch.setenv("CULVERT_WG_HTTPS_TUNNEL_PATH_PREFIX", value)
        cfg = Config.from_settings()
        assert cfg.wg_https_tunnel_path_prefixes == prefixes
        if valid:
            cfg.validate()
        else:
            with pytest.raises(SystemExit):
                cfg.validate()


class TestClientDownloadValidation:
    """Client download server requires the bearer token at validate() time."""

    @pytest.mark.parametrize(
        ("name", "value"),
        [
            ("CULVERT_CLIENT_DOWNLOAD_TLS_CERT", "/tls/cert.pem"),
            ("CULVERT_CLIENT_DOWNLOAD_TLS_KEY", "/tls/key.pem"),
        ],
    )
    def test_lone_tls_cert_or_key_fails(self, clean_env, monkeypatch, name, value):
        """Half a pair would serve the token and private keys over plain HTTP."""
        monkeypatch.setenv("CULVERT_CLIENT_DOWNLOAD_ENABLED", "true")
        monkeypatch.setenv("CULVERT_CLIENT_DOWNLOAD_TOKEN", "e2e-token")
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv(name, value)
        exited, errors = _validate_capturing(Config.from_settings())
        assert exited
        assert "must be set together" in errors


class TestOtelTlsProfile:
    """A profile the push can't use stops the start, because scalo only drops the push."""

    @pytest.mark.parametrize(
        ("profile", "protocol", "endpoint", "error"),
        [
            ("public-web", "http", "https://collector.example.com", ""),
            ("", "grpc", "http://collector:4317", ""),
            ("public-web", "grpc", "https://collector.example.com", "protocol: http"),
            ("public-web", "http", "http://collector:4318", "https://"),
            ("no-such", "http", "https://collector.example.com", "no-such"),
        ],
    )
    def test_the_profile_is_checked_at_start(
        self, clean_env, monkeypatch, profile, protocol, endpoint, error
    ):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_OTEL_ENABLED", "true")
        monkeypatch.setenv("CULVERT_OTEL_ENDPOINT", endpoint)
        monkeypatch.setenv("CULVERT_OTEL_PROTOCOL", protocol)
        monkeypatch.setenv("CULVERT_OTEL_TLS_PROFILE", profile)
        _, errors = _validate_capturing(Config.from_settings())
        found = [e for e in errors.splitlines() if "CULVERT_OTEL_TLS_PROFILE" in e]
        assert bool(found) is bool(error), errors
        assert error in errors


class TestMistypedSettingsStopStartup:
    """A typo must not turn into a quiet default, least of all a security one."""

    @pytest.mark.parametrize(
        ("name", "value"),
        [
            # Read as false, these would drop the metadata guard and isolation.
            ("CULVERT_BLOCK_LINK_LOCAL", "ture"),
            ("CULVERT_CLIENT_ISOLATION", "enabled"),
            ("CULVERT_UDP_PORT", "119x"),
            ("CULVERT_MAX_CLIENTS", "lots"),
            # A boolean is an int to Python, so it would read as 1 or 0.
            ("CULVERT_MAX_CLIENTS", "true"),
            ("CULVERT_CRL_POLL_SECONDS", "false"),
            # Cut to 0, which turns the refresh off.
            ("CULVERT_CRL_REFRESH_HOURS", "0.5"),
        ],
    )
    def test_unrecognised_value_exits(self, clean_env, monkeypatch, name, value):
        monkeypatch.setenv(name, value)
        with pytest.raises(SystemExit):
            Config.from_settings()

    def test_a_float_that_is_a_whole_number_is_taken(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_CRL_REFRESH_HOURS", "12.0")
        assert Config.from_settings().crl_refresh_hours == 12

    def test_empty_boolean_reads_as_unset(self, clean_env, monkeypatch):
        """Compose passes ${VAR:-} as an empty string for an unset variable."""
        monkeypatch.setenv("CULVERT_BLOCK_LINK_LOCAL", "")
        assert Config.from_settings().block_link_local is True

    @pytest.mark.parametrize(
        "hostname", ["vpn.example.com\n", "vpn example.com", "-vpn.example.com"]
    )
    def test_malformed_hostname_is_rejected(self, hostname):
        """A trailing newline satisfies `$` and would reach the generated configs."""
        from lib.config import ValidationError, validate_hostname

        with pytest.raises(ValidationError):
            validate_hostname(hostname, "CULVERT_SERVER_CN")


class TestExampleProfile:
    """Regression lock: the shipped profiles/example.yaml loads cleanly."""

    def test_example_profile_values(self, clean_env, monkeypatch):
        """Loading profiles/example.yaml applies its placeholder defaults."""
        from pathlib import Path

        project_root = Path(__file__).resolve().parents[2]
        example_yaml = project_root / "profiles" / "example.yaml"
        monkeypatch.setenv("CULVERT_PROFILE", str(example_yaml))

        cfg = Config.from_settings()

        assert cfg.org_name == "Example Org"
        assert cfg.server_cn == "vpn.example.com"
        assert cfg.ca_cn == "Example Org VPN CA"
        assert cfg.stunnel_cert == "/etc/vpn/oauth2-tls/fullchain.pem"
        assert cfg.stunnel_key == "/etc/vpn/oauth2-tls/privkey.key"
        assert cfg.push_routes == "10.0.0.0/24,10.0.1.0/24"
        assert cfg.dns_domain == "internal.example.com"


class TestExternalEndpoint:
    """The address clients dial is separable from the certificate identity."""

    def test_defaults_to_server_cn(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        cfg = Config.from_settings()

        assert cfg.client_endpoint == "vpn.example.com"

    def test_overrides_server_cn_without_changing_it(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.internal")
        monkeypatch.setenv("CULVERT_EXTERNAL_ENDPOINT", "203.0.113.10")
        cfg = Config.from_settings()

        assert cfg.client_endpoint == "203.0.113.10"
        assert cfg.server_cn == "vpn.internal"

    @pytest.mark.parametrize(
        "endpoint",
        ["vpn.example.com", "203.0.113.10", "[2001:db8::1]"],
    )
    def test_accepts_hostname_ipv4_and_bracketed_ipv6(
        self, clean_env, monkeypatch, endpoint
    ):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_EXTERNAL_ENDPOINT", endpoint)
        cfg = Config.from_settings()
        cfg.validate()

    @pytest.mark.parametrize(
        ("endpoint", "reason"),
        [
            ("[2001:db8::1", "missing its closing bracket"),
            ("[vpn.example.com]", "not a valid bracketed IPv6 literal"),
            ("", "is required"),
        ],
    )
    def test_rejects_a_malformed_bracketed_literal(self, endpoint, reason):
        """validate_endpoint is called on any explicit external endpoint."""
        from lib.config import ValidationError, validate_endpoint

        with pytest.raises(ValidationError, match=reason):
            validate_endpoint(endpoint, "CULVERT_EXTERNAL_ENDPOINT")

    def test_a_malformed_endpoint_stops_startup(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_EXTERNAL_ENDPOINT", "[2001:db8::1")
        exited, errors = _validate_capturing(Config.from_settings())
        assert exited
        assert "CULVERT_EXTERNAL_ENDPOINT='[2001:db8::1'" in errors

    @pytest.mark.parametrize(
        ("endpoint", "zone", "inside"),
        [
            # The shape that shipped.
            ("vpn.example.org", "example.org", True),
            ("vpn.corp.example.com", "corp.example.com", True),
            ("vpn.corp.example.com", "~corp.example.com", True),
            ("corp.example.com", "corp.example.com", True),
            ("vpn.example.net", "corp.example.com", False),
            # A suffix match must not fire on a neighbouring zone.
            ("vpn.notcorp.example.com", "corp.example.com", False),
            ("203.0.113.10", "corp.example.com", False),
            ("vpn.example.com", "", False),
        ],
    )
    def test_detects_an_endpoint_inside_the_served_zone(
        self, endpoint: str, zone: str, inside: bool
    ) -> None:
        assert endpoint_inside_zone(endpoint, zone) is inside


class TestDnsDomainValidation:
    """The routing prefix is tolerated, and a malformed zone is not."""

    @pytest.mark.parametrize("domain", ["corp.example.com", "~corp.example.com", ""])
    def test_accepts(self, clean_env, monkeypatch, domain):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_DNS_DOMAIN", domain)
        cfg = Config.from_settings()
        cfg.validate()


class TestValidatorErrorPrefix:
    """Validator error messages must use CULVERT_ prefix."""

    def test_an_unknown_protocol_is_rejected(self, clean_env, monkeypatch):
        import pytest

        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_PROTOCOL", "invalid")
        with pytest.raises(SystemExit):
            Config.from_settings().validate()

    def test_invalid_port_error_uses_new_prefix(self, clean_env, monkeypatch):
        """Validator errors use CULVERT_ prefix, not DFE_VPN_."""
        import io

        import pytest
        from scalo.logger import logger

        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_HTTPS_ENABLED", "false")
        monkeypatch.setenv("CULVERT_UDP_PORT", "99999")

        sink = io.StringIO()
        sink_id = logger.add(sink, level="ERROR")
        try:
            cfg = Config.from_settings()
            with pytest.raises(SystemExit):
                cfg.validate()
            output = sink.getvalue()
        finally:
            logger.remove(sink_id)

        assert "CULVERT_UDP_PORT" in output
        assert "DFE_VPN_" not in output
        assert "HYPERI_VPN_" not in output


class TestRoutingControlConfig:
    """Routing-control fields: defaults, validation, warning path."""

    def test_defaults(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        cfg = Config.from_settings()
        assert cfg.routing_control_enabled is False
        assert cfg.client_isolation is True
        assert cfg.allowed_destinations == ""
        assert cfg.downstream_admin_cidrs == ""

    def test_valid_lists_pass(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_ROUTING_CONTROL_ENABLED", "true")
        monkeypatch.setenv("CULVERT_CLIENT_ISOLATION", "false")
        monkeypatch.setenv(
            "CULVERT_ALLOWED_DESTINATIONS",
            "100.96.0.0/16,10.20.0.0/24,198.19.0.0/16:8080/tcp",
        )
        monkeypatch.setenv("CULVERT_DOWNSTREAM_ADMIN_CIDRS", "10.10.0.0/16")
        cfg = Config.from_settings()
        cfg.validate()
        assert cfg.client_isolation is False


def _validate_capturing(cfg: Config, level: str = "ERROR") -> tuple[bool, str]:
    """Run validate(), returning whether it exited and what it logged at level."""
    import io

    from scalo.logger import logger

    sink = io.StringIO()
    sink_id = logger.add(sink, level=level)
    try:
        try:
            cfg.validate()
            exited = False
        except SystemExit:
            exited = True
    finally:
        logger.remove(sink_id)
    return exited, sink.getvalue()


# Every row names a server CN unless its absence is the case, so validate() can only
# stop on the reason given.
_CN = {"CULVERT_SERVER_CN": "vpn.example.com"}
_EXTERNAL = {**_CN, "CULVERT_PKI_MODE": "external"}
_EXTERNAL_PATHS = {
    **_EXTERNAL,
    "CULVERT_SECRETS_CA_CERT_PATH": "/certs/ca.crt",
    "CULVERT_SECRETS_SERVER_CERT_PATH": "/certs/server.crt",
    "CULVERT_SECRETS_SERVER_KEY_PATH": "/certs/server.key",
}
_STUNNEL_PAIR = {
    "CULVERT_STUNNEL_CERT": "/path/to/fullchain.pem",
    "CULVERT_STUNNEL_KEY": "/path/to/server.key",
}
_WG_HTTPS = {**_CN, "CULVERT_WG_HTTPS_TUNNEL_ENABLED": "true"}
_ROUTING = {**_CN, "CULVERT_ROUTING_CONTROL_ENABLED": "true"}

_REJECTED = {
    "external-pki-without-provider": (
        _EXTERNAL,
        "CULVERT_SECRETS_PROVIDER is required",
    ),
    "external-pki-without-cert-paths": (
        {**_EXTERNAL, "CULVERT_SECRETS_PROVIDER": "file"},
        "CULVERT_SECRETS_CA_CERT_PATH is required",
    ),
    "openbao-without-address": (
        {**_EXTERNAL_PATHS, "CULVERT_SECRETS_PROVIDER": "openbao"},
        "CULVERT_SECRETS_OPENBAO_ADDRESS is required",
    ),
    "unknown-secrets-provider": (
        {**_EXTERNAL_PATHS, "CULVERT_SECRETS_PROVIDER": "gcp"},
        "CULVERT_SECRETS_PROVIDER='gcp' must be one of",
    ),
    "openvpn-without-server-cn": (
        {"CULVERT_PROTOCOL": "openvpn", "CULVERT_HTTPS_ENABLED": "false"},
        "CULVERT_SERVER_CN is required",
    ),
    "https-without-stunnel-pair": (
        {**_CN, "CULVERT_HTTPS_ENABLED": "true"},
        "CULVERT_STUNNEL_CERT is required when HTTPS listener enabled",
    ),
    # wstunnel serves WSS with the stunnel cert pair.
    "wg-https-without-stunnel-pair": (
        {**_WG_HTTPS, "CULVERT_PROTOCOL": "wireguard"},
        "CULVERT_STUNNEL_CERT is required when WireGuard over HTTPS enabled",
    ),
    "wg-https-beside-openvpn-without-pair": (
        {**_WG_HTTPS, "CULVERT_PROTOCOL": "both"},
        "CULVERT_STUNNEL_CERT is required when WireGuard over HTTPS enabled",
    ),
    "download-server-without-token": (
        {**_CN, "CULVERT_CLIENT_DOWNLOAD_ENABLED": "true"},
        "CULVERT_CLIENT_DOWNLOAD_TOKEN is required",
    ),
    "admin-cidr-out-of-range": (
        {**_ROUTING, "CULVERT_DOWNSTREAM_ADMIN_CIDRS": "10.0.0.0/33"},
        "CULVERT_DOWNSTREAM_ADMIN_CIDRS contains invalid CIDR",
    ),
    "destination-not-a-cidr": (
        {**_ROUTING, "CULVERT_ALLOWED_DESTINATIONS": "not-a-cidr"},
        "does not start with an IPv4 CIDR",
    ),
    "netmask-short": (
        {**_CN, "CULVERT_UDP_NETMASK": "255.255.0"},
        "is not a valid subnet: 10.8.0.0/255.255.0",
    ),
    "netmask-noncontiguous": (
        {**_CN, "CULVERT_UDP_NETMASK": "255.0.255.0"},
        "is not a valid subnet: 10.8.0.0/255.0.255.0",
    ),
    # A port is appended, so a bare v6 literal is ambiguous.
    "endpoint-unbracketed-ipv6": (
        {**_CN, "CULVERT_EXTERNAL_ENDPOINT": "2001:db8::1"},
        "must be bracketed",
    ),
    "dns-zone-malformed": (
        {**_CN, "CULVERT_DNS_DOMAIN": "not a domain!!"},
        "CULVERT_DNS_DOMAIN='not a domain!!' is not a valid hostname",
    ),
    # Also proves validate() can import lib.wireguard: without it the overlap check
    # is skipped with only a warning.
    "openvpn-overlaps-wireguard": (
        {
            **_CN,
            "CULVERT_PROTOCOL": "both",
            "CULVERT_HTTPS_ENABLED": "false",
            "CULVERT_TCP_ENABLED": "false",
            "CULVERT_UDP_NETWORK": "192.168.50.0",
            "CULVERT_WG_NETWORK": "192.168.50.0/24",
        },
        "overlaps WireGuard",
    ),
    "udp-overlaps-tcp-without-wireguard": (
        {
            **_CN,
            "CULVERT_PROTOCOL": "openvpn",
            "CULVERT_TCP_ENABLED": "true",
            "CULVERT_UDP_NETWORK": "192.168.77.0",
            "CULVERT_TCP_NETWORK": "192.168.77.0",
        },
        "overlaps OpenVPN-TCP",
    ),
}

_ACCEPTED = {
    "external-pki-from-files": {
        **_EXTERNAL_PATHS,
        "CULVERT_HTTPS_ENABLED": "false",
        "CULVERT_SECRETS_PROVIDER": "file",
    },
    "wireguard-external-pki-without-openvpn-paths": {
        **_EXTERNAL,
        "CULVERT_PROTOCOL": "wireguard",
        "CULVERT_HTTPS_ENABLED": "false",
        "CULVERT_SECRETS_PROVIDER": "file",
    },
    "https-with-stunnel-pair": {
        **_CN,
        **_STUNNEL_PAIR,
        "CULVERT_HTTPS_ENABLED": "true",
    },
    "https-off-needs-no-pair": {**_CN, "CULVERT_HTTPS_ENABLED": "false"},
    "wg-https-with-stunnel-pair": {
        **_WG_HTTPS,
        **_STUNNEL_PAIR,
        "CULVERT_PROTOCOL": "wireguard",
    },
    "wg-https-ignored-without-wireguard": {
        **_WG_HTTPS,
        "CULVERT_PROTOCOL": "openvpn",
    },
    "download-server-with-token": {
        **_CN,
        "CULVERT_CLIENT_DOWNLOAD_ENABLED": "true",
        "CULVERT_CLIENT_DOWNLOAD_TOKEN": "e2e-token",
    },
    "download-server-off-without-token": _CN,
    "wireguard-only-without-server-cn": {"CULVERT_PROTOCOL": "wireguard"},
    # UDP, TCP, HTTPS, WireGuard and its HTTPS tunnel on the shipped subnets.
    "every-listener-on-default-subnets": {
        **_WG_HTTPS,
        "CULVERT_PROTOCOL": "both",
        "CULVERT_UDP_ENABLED": "true",
        "CULVERT_TCP_ENABLED": "true",
        "CULVERT_HTTPS_ENABLED": "true",
        "CULVERT_STUNNEL_CERT": "/etc/vpn/tls/fullchain.pem",
        "CULVERT_STUNNEL_KEY": "/etc/vpn/tls/server.key",
    },
    # A warning, not an error.
    "cidrs-with-routing-control-off": {
        **_CN,
        "CULVERT_DOWNSTREAM_ADMIN_CIDRS": "10.10.0.0/16",
    },
    "netmask-wide": {**_CN, "CULVERT_UDP_NETMASK": "255.255.0.0"},
}


@pytest.mark.parametrize(("env", "reason"), _REJECTED.values(), ids=_REJECTED)
def test_validate_stops_the_start(clean_env, monkeypatch, env, reason):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    exited, errors = _validate_capturing(Config.from_settings())
    assert exited
    assert reason in errors


@pytest.mark.parametrize("env", _ACCEPTED.values(), ids=_ACCEPTED)
def test_validate_accepts(clean_env, monkeypatch, env):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    Config.from_settings().validate()


class TestOAuth2Validation:
    """An OIDC listener with a missing setting fails at startup, not at login."""

    @pytest.fixture
    def oauth2_env(self, clean_env, monkeypatch, tmp_path):
        """A complete OAuth2 configuration whose TLS files exist."""
        cert, key = tmp_path / "tls.crt", tmp_path / "tls.key"
        cert.write_text("cert")
        key.write_text("key")
        for name, value in {
            "CULVERT_SERVER_CN": "vpn.example.com",
            "CULVERT_OAUTH2_ENABLED": "true",
            "CULVERT_OAUTH2_ISSUER": "https://idp.example.com/realms/vpn",
            "CULVERT_OAUTH2_CLIENT_ID": "culvert",
            "CULVERT_OAUTH2_CLIENT_SECRET": "client-secret",
            "CULVERT_OAUTH2_TLS_CERT": str(cert),
            "CULVERT_OAUTH2_TLS_KEY": str(key),
        }.items():
            monkeypatch.setenv(name, value)
        return monkeypatch

    def test_complete_configuration_passes(self, oauth2_env):
        exited, errors = _validate_capturing(Config.from_settings())
        assert not exited, errors

    @pytest.mark.parametrize(
        "variable",
        [
            "CULVERT_OAUTH2_ISSUER",
            "CULVERT_OAUTH2_CLIENT_ID",
            "CULVERT_OAUTH2_CLIENT_SECRET",
            "CULVERT_OAUTH2_TLS_CERT",
            "CULVERT_OAUTH2_TLS_KEY",
        ],
    )
    def test_each_required_setting_is_named(self, oauth2_env, variable):
        oauth2_env.delenv(variable)
        exited, errors = _validate_capturing(Config.from_settings())
        assert exited
        assert f"{variable} is required when OAuth2 is enabled" in errors

    @pytest.mark.parametrize(
        "issuer", ["ftp://idp.example.com", "idp.example.com", "//idp.example.com"]
    )
    def test_issuer_must_be_an_http_url(self, oauth2_env, issuer):
        oauth2_env.setenv("CULVERT_OAUTH2_ISSUER", issuer)
        exited, errors = _validate_capturing(Config.from_settings())
        assert exited
        assert "must be a valid URL" in errors

    def test_plain_http_issuer_warns(self, oauth2_env):
        oauth2_env.setenv("CULVERT_OAUTH2_ISSUER", "http://idp.example.com/realms/vpn")
        exited, warnings = _validate_capturing(Config.from_settings(), "WARNING")
        assert not exited
        assert "CULVERT_OAUTH2_ISSUER is plain http" in warnings

    def test_tls_files_not_yet_present_only_warn(self, oauth2_env, tmp_path):
        """The cert may be mounted after validation, so absence is not fatal."""
        oauth2_env.setenv("CULVERT_OAUTH2_TLS_CERT", str(tmp_path / "later.crt"))
        oauth2_env.setenv("CULVERT_OAUTH2_TLS_KEY", str(tmp_path / "later.key"))
        exited, warnings = _validate_capturing(Config.from_settings(), "WARNING")
        assert not exited
        assert "CULVERT_OAUTH2_TLS_CERT=" in warnings
        assert "CULVERT_OAUTH2_TLS_KEY=" in warnings


class TestServerSettingValidation:
    """Settings outside their allowed set fail with the variable named."""

    @pytest.mark.parametrize(
        ("overrides", "expected"),
        [
            pytest.param(
                {"CULVERT_KEY_TYPE": "dsa"}, "CULVERT_KEY_TYPE='dsa'", id="key-type"
            ),
            pytest.param(
                {"CULVERT_PROTOCOL": "ipsec"}, "CULVERT_PROTOCOL='ipsec'", id="protocol"
            ),
            pytest.param(
                {"CULVERT_PKI_MODE": "vault"}, "CULVERT_PKI_MODE='vault'", id="pki-mode"
            ),
            pytest.param(
                {"CULVERT_LOG_MODE": "syslog"},
                "CULVERT_LOG_MODE='syslog'",
                id="log-mode",
            ),
            pytest.param(
                {"CULVERT_UDP_ENABLED": "false"},
                "At least one OpenVPN listener must be enabled",
                id="no-listener",
            ),
            pytest.param(
                {"CULVERT_DATA_CIPHERS": "AES-256-GCM\nscript-security 3"},
                "CULVERT_DATA_CIPHERS=",
                id="data-ciphers-newline",
            ),
            pytest.param(
                {"CULVERT_DATA_CIPHERS": "AES-256-GCM CHACHA20-POLY1305"},
                "CULVERT_DATA_CIPHERS=",
                id="data-ciphers-space",
            ),
            pytest.param(
                {"CULVERT_MAX_CLIENTS": "0"}, "CULVERT_MAX_CLIENTS=0", id="max-zero"
            ),
            pytest.param(
                {"CULVERT_MAX_CLIENTS": "-3"}, "CULVERT_MAX_CLIENTS=-3", id="max-neg"
            ),
            pytest.param(
                {"CULVERT_MAX_CLIENTS": "16777216"},
                "CULVERT_MAX_CLIENTS=16777216",
                id="max-over",
            ),
            pytest.param(
                {
                    "CULVERT_PROTOCOL": "wireguard",
                    "CULVERT_WG_NETWORK": "10.8.3.0/24; id",
                },
                "CULVERT_WG_NETWORK='10.8.3.0/24; id' is not an IPv4 CIDR",
                id="wg-network-shell",
            ),
            pytest.param(
                {"CULVERT_PROTOCOL": "both", "CULVERT_WG_NETWORK": "fd00:8::/64"},
                "CULVERT_WG_NETWORK='fd00:8::/64' is not an IPv4 CIDR",
                id="wg-network-ipv6",
            ),
            pytest.param(
                {"CULVERT_ALLOWED_DESTINATIONS": "10.20.0.0/16:8080"},
                "CULVERT_ALLOWED_DESTINATIONS entry '10.20.0.0/16:8080'",
                id="destination-port-without-protocol",
            ),
            pytest.param(
                {
                    "CULVERT_PKI_MODE": "external",
                    "CULVERT_SECRETS_PROVIDER": "aws",
                    "CULVERT_SECRETS_CA_CERT_PATH": "ca",
                    "CULVERT_SECRETS_SERVER_CERT_PATH": "crt",
                    "CULVERT_SECRETS_SERVER_KEY_PATH": "key",
                },
                "CULVERT_SECRETS_AWS_REGION is required",
                id="aws-region",
            ),
            pytest.param(
                {
                    "CULVERT_PKI_MODE": "external",
                    "CULVERT_SECRETS_PROVIDER": "openbao",
                    "CULVERT_SECRETS_OPENBAO_ADDRESS": "https://bao.example.com",
                    "CULVERT_SECRETS_OPENBAO_AUTH_METHOD": "kubernetes",
                    "CULVERT_SECRETS_CA_CERT_PATH": "ca",
                    "CULVERT_SECRETS_SERVER_CERT_PATH": "crt",
                    "CULVERT_SECRETS_SERVER_KEY_PATH": "key",
                },
                "CULVERT_SECRETS_OPENBAO_ROLE is required",
                id="openbao-role",
            ),
        ],
    )
    def test_rejected_with_the_variable_named(
        self, clean_env, monkeypatch, overrides, expected
    ):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        for name, value in overrides.items():
            monkeypatch.setenv(name, value)
        exited, errors = _validate_capturing(Config.from_settings())
        assert exited
        assert expected in errors


class TestCrlDaysValidation:
    """CULVERT_CRL_DAYS: a positive whole number of days, default 180."""

    def test_unset_defaults_to_180(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        cfg = Config.from_settings()
        assert cfg.crl_days == 180
        exited, _ = _validate_capturing(cfg)
        assert not exited

    def test_valid_value_passes(self, clean_env, monkeypatch):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        monkeypatch.setenv("CULVERT_CRL_DAYS", "365")
        cfg = Config.from_settings()
        assert cfg.crl_days == 365
        exited, _ = _validate_capturing(cfg)
        assert not exited

    @pytest.mark.parametrize("value", ["0", "-30", "forever", "30d"])
    def test_a_value_that_is_no_day_count_stops_the_load(
        self, clean_env, monkeypatch, value
    ):
        """update-crl and revoke-client load without validate()."""
        from scalo.logger import logger

        monkeypatch.setenv("CULVERT_CRL_DAYS", value)
        lines: list[str] = []
        sink = logger.add(lines.append, level="ERROR", format="{message}")
        try:
            with pytest.raises(SystemExit):
                Config.from_settings()
        finally:
            logger.remove(sink)

        assert "CULVERT_CRL_DAYS" in "".join(lines)


class TestListenersFollowTheProtocol:
    """A listener runs when its own flag is on and the protocol has OpenVPN."""

    def test_none_runs_under_wireguard_alone(self):
        cfg = Config(protocol="wireguard", tcp_enabled=True, https_enabled=True)

        assert not any(each.enabled for each in openvpn_listeners(cfg))

    @pytest.mark.parametrize(
        "env",
        [
            pytest.param(
                {"CULVERT_PROTOCOL": "wireguard", "CULVERT_OAUTH2_ENABLED": "true"},
                id="wireguard-only",
            ),
            pytest.param({"CULVERT_OAUTH2_TCP_ENABLED": "true"}, id="listener-off"),
        ],
    )
    def test_oidc_is_not_asked_for_where_no_listener_signs_in(
        self, clean_env, monkeypatch, env
    ):
        monkeypatch.setenv("CULVERT_SERVER_CN", "vpn.example.com")
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        cfg = Config.from_settings()

        exited, said = _validate_capturing(cfg, level="WARNING")

        assert not cfg.any_oauth2
        assert not exited, said
        assert "no running listener signs in with OIDC" in said


class TestClientCapacity:
    """What each running tunnel holds: its cap, bounded by its pool."""

    @pytest.mark.parametrize(
        ("settings", "expected"),
        [
            pytest.param({"max_clients": 100}, {"udp": 100}, id="one-listener"),
            pytest.param(
                {"max_clients": 100, "tcp_enabled": True, "https_enabled": True},
                {"udp": 100, "https": 100, "tcp": 100},
                id="three-listeners",
            ),
            pytest.param({"max_clients": 1000}, {"udp": 253}, id="pool-below-the-cap"),
            pytest.param(
                {"max_clients": 100, "udp_netmask": "255.255.255.240"},
                {"udp": 13},
                id="narrow-netmask",
            ),
            pytest.param(
                {"max_clients": 100, "protocol": "both"},
                {"udp": 100, "wg0": 253},
                id="with-wireguard",
            ),
            pytest.param(
                {"max_clients": 100, "protocol": "wireguard"},
                {"wg0": 253},
                id="wireguard",
            ),
        ],
    )
    def test_capacity(self, settings, expected):
        assert Config(**settings).client_capacity == expected


class TestDotenvScope:
    """culvert reads the .env in its working directory and none above it.

    A .env in a parent directory belongs to whatever else lives there, and
    walking up to it would hand that project's values to the VPN server.
    """

    @pytest.fixture
    def server_cn_restored(self, clean_env, monkeypatch):
        """Undo the CULVERT_SERVER_CN a loaded .env writes into the environment."""
        monkeypatch.setenv("CULVERT_SERVER_CN", "placeholder")
        monkeypatch.delenv("CULVERT_SERVER_CN")

    def test_a_parent_directory_env_file_is_not_read(
        self, server_cn_restored, monkeypatch, tmp_path
    ):
        (tmp_path / ".env").write_text(
            "CULVERT_SERVER_CN=from-parent.example\n", encoding="utf-8"
        )
        child = tmp_path / "child"
        child.mkdir()
        monkeypatch.chdir(child)
        assert Config.from_settings().server_cn == ""

    def test_the_working_directory_env_file_is_read(
        self, server_cn_restored, monkeypatch, tmp_path
    ):
        """The control: the same file one level down is read."""
        (tmp_path / ".env").write_text(
            "CULVERT_SERVER_CN=from-cwd.example\n", encoding="utf-8"
        )
        monkeypatch.chdir(tmp_path)
        assert Config.from_settings().server_cn == "from-cwd.example"
