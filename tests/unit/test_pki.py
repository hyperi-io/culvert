#  Project:      culvert
#  File:         test_pki.py
#  Purpose:      Tests for PKI module (local + external modes)
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

import os
import stat
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from lib.pki import migrate_client_tc_keys, validate_client_name


@pytest.mark.parametrize(
    ("name", "ok"),
    [
        ("alice-2", True),
        ("a" * 64, True),
        ("", False),
        ("a" * 65, False),
        ("../ca", False),
        ("sub/name", False),
        ("alice\n", False),
        ("alice\r", False),
        ("alice\x00", False),
        ("al ice", False),
        ("a" * 10_000, False),
    ],
)
def test_client_name_validation(name, ok):
    """A name reaches PKI file paths, the certificate CN and the download URL unescaped."""
    assert validate_client_name(name) is ok


# ---------------------------------------------------------------------------
# PKI material validation
# ---------------------------------------------------------------------------

TC_SERVER_KEY = (
    b"-----BEGIN OpenVPN tls-crypt-v2 server key-----\n"
    b"dGxzLWNyeXB0LXYyIHNlcnZlciBrZXk=\n"
    b"-----END OpenVPN tls-crypt-v2 server key-----\n"
)


@pytest.fixture
def material(issue_cert, write_crl, tmp_path):
    """A CA, a server certificate it signed, and a CRL it signed, as real PEM."""
    ca = issue_cert("culvert-test-ca", is_ca=True)
    server = issue_cert("vpn.example.test", issuer=ca)
    crl = tmp_path / "material-crl.pem"
    write_crl(crl, datetime.now(UTC) + timedelta(days=30), issuer=ca)
    return SimpleNamespace(ca=ca, server=server, crl=crl.read_bytes())


class TestPkiSetProblems:
    """Fetched material is accepted only as one coherent server PKI."""

    @staticmethod
    def _problems(material, issue_cert, write_crl, tmp_path, case):
        from lib.pki import pki_set_problems

        files = {
            "ca": material.ca.cert_pem,
            "cert": material.server.cert_pem,
            "key": material.server.key_pem,
            "crl": material.crl,
            "tc_key": TC_SERVER_KEY,
        }
        if case == "key_of_another_server":
            files["key"] = issue_cert("other", issuer=material.ca).key_pem
        elif case == "cert_from_another_ca":
            other_ca = issue_cert("other-ca", is_ca=True)
            other = issue_cert("vpn.example.test", issuer=other_ca)
            files["cert"], files["key"] = other.cert_pem, other.key_pem
        elif case == "expired_cert":
            expired = issue_cert("vpn.example.test", issuer=material.ca, valid_days=-1)
            files["cert"], files["key"] = expired.cert_pem, expired.key_pem
        elif case == "pem_shaped_garbage":
            files["cert"] = (
                b"-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"
            )
        elif case == "crl_from_another_ca":
            write_crl(tmp_path / "other.pem", datetime.now(UTC) + timedelta(days=30))
            files["crl"] = (tmp_path / "other.pem").read_bytes()
        elif case == "client_tc_key":
            files["tc_key"] = TC_SERVER_KEY.replace(b"server", b"client")
        return pki_set_problems(
            files["ca"], files["cert"], files["key"], files["crl"], files["tc_key"]
        )

    @pytest.mark.parametrize(
        ("case", "want"),
        [
            pytest.param("valid", None, id="valid"),
            pytest.param("key_of_another_server", "does not match", id="foreign_key"),
            pytest.param("cert_from_another_ca", "does not verify", id="foreign_ca"),
            pytest.param("expired_cert", "does not verify", id="expired"),
            pytest.param("pem_shaped_garbage", "not an X.509", id="garbage"),
            pytest.param("crl_from_another_ca", "CRL", id="foreign_crl"),
            pytest.param("client_tc_key", "tls-crypt-v2", id="client_tc_key"),
        ],
    )
    def test_material(self, material, issue_cert, write_crl, tmp_path, case, want):
        problems = self._problems(material, issue_cert, write_crl, tmp_path, case)
        if want is None:
            assert problems == []
        else:
            assert any(want in problem for problem in problems), problems

    def test_a_certificate_text_dump_is_accepted(self, material):
        """Easy-RSA writes a readable dump above the PEM block of what it issues."""
        from lib.pki import pki_set_problems

        dump = b"Certificate:\n    Data:\n        Version: 3 (0x2)\n"
        assert (
            pki_set_problems(
                dump + material.ca.cert_pem,
                dump + material.server.cert_pem,
                material.server.key_pem,
            )
            == []
        )


# ---------------------------------------------------------------------------
# Provider factory
# ---------------------------------------------------------------------------


class TestCreateManager:
    """Tests for the SecretsManager factory."""

    def test_file_manager(self, clean_env, monkeypatch):
        import asyncio

        from lib.config import Config
        from lib.pki import create_manager

        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "file")
        cfg = Config.from_settings()
        manager = create_manager(cfg)
        try:
            assert type(manager).__name__ == "SecretsManager"
            # File provider is registered and healthy out of the box
            assert manager.health_check_sync().get("file") is True
        finally:
            asyncio.run(manager.close())

    def test_unknown_provider_exits(self, clean_env, monkeypatch):
        from lib.config import Config
        from lib.pki import create_manager

        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "gcp")
        cfg = Config.from_settings()
        with pytest.raises(SystemExit):
            create_manager(cfg)

    @pytest.fixture
    def aws_env(self, tmp_path, monkeypatch):
        """Strip the ambient AWS settings so only culvert's config can name a region.

        Fake static credentials, a disabled metadata endpoint and a dead local
        Secrets Manager endpoint keep a regression off the network: a region
        defaulted by mistake would then fail on a refused connection rather
        than reach AWS.
        """
        for name in (
            "AWS_REGION",
            "AWS_DEFAULT_REGION",
            "AWS_PROFILE",
            "AWS_DEFAULT_PROFILE",
        ):
            monkeypatch.delenv(name, raising=False)
        monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-aws-config"))
        monkeypatch.setenv(
            "AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-aws-creds")
        )
        monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
        monkeypatch.setenv("AWS_ENDPOINT_URL_SECRETS_MANAGER", "http://127.0.0.1:9")
        monkeypatch.setenv("AWS_MAX_ATTEMPTS", "1")
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "culvert-test")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "culvert-test")

    def test_aws_region_unset_is_not_defaulted(self, clean_env, aws_env, monkeypatch):
        """With no region anywhere the client cannot be built, so a read fails."""
        import asyncio

        from lib.config import Config
        from lib.pki import create_manager
        from scalo.secrets.exceptions import ProviderError

        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "aws")
        cfg = Config.from_settings()
        assert cfg.secrets_aws_region == ""
        manager = create_manager(cfg)
        try:
            with pytest.raises(ProviderError, match="must specify a region"):
                manager.get_sync("culvert/ca", provider="aws")
        finally:
            asyncio.run(manager.close())

    def test_aws_region_reaches_the_client(self, clean_env, aws_env, monkeypatch):
        import asyncio

        from lib.config import Config
        from lib.pki import create_manager

        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "aws")
        monkeypatch.setenv("CULVERT_SECRETS_AWS_REGION", "ap-southeast-2")
        cfg = Config.from_settings()
        manager = create_manager(cfg)
        try:
            client = manager._providers["aws"]._get_sync_client()
            assert client.meta.region_name == "ap-southeast-2"
        finally:
            asyncio.run(manager.close())


# ---------------------------------------------------------------------------
# External PKI fetch (using real FileProvider + temp files)
# ---------------------------------------------------------------------------

FAKE_CA = "-----BEGIN CERTIFICATE-----\nFAKE_CA\n-----END CERTIFICATE-----\n"
FAKE_CERT = "-----BEGIN CERTIFICATE-----\nFAKE_CERT\n-----END CERTIFICATE-----\n"
FAKE_KEY = "-----BEGIN PRIVATE KEY-----\nFAKE_KEY\n-----END PRIVATE KEY-----\n"
FAKE_CRL = "-----BEGIN X509 CRL-----\nFAKE_CRL\n-----END X509 CRL-----\n"


class TestFetchExternalPki:
    """Tests for external PKI fetch with resilience."""

    @pytest.fixture
    def pki_env(self, tmp_path, clean_env, monkeypatch, material):
        """Set up temp PKI dir and source cert files for FileProvider."""
        from lib.config import Config

        # Source certs (what FileProvider reads)
        src = tmp_path / "source"
        src.mkdir()
        (src / "ca.crt").write_bytes(material.ca.cert_pem)
        (src / "server.crt").write_bytes(material.server.cert_pem)
        (src / "server.key").write_bytes(material.server.key_pem)
        (src / "crl.pem").write_bytes(material.crl)

        # PKI dest dir
        pki = tmp_path / "pki"
        pki.mkdir()
        (pki / "issued").mkdir()
        (pki / "private").mkdir()

        monkeypatch.setenv("CULVERT_PKI_MODE", "external")
        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "file")
        monkeypatch.setenv("CULVERT_SECRETS_CA_CERT_PATH", str(src / "ca.crt"))
        monkeypatch.setenv(
            "CULVERT_SECRETS_SERVER_CERT_PATH",
            str(src / "server.crt"),
        )
        monkeypatch.setenv(
            "CULVERT_SECRETS_SERVER_KEY_PATH",
            str(src / "server.key"),
        )
        monkeypatch.setenv("CULVERT_SECRETS_CRL_PATH", str(src / "crl.pem"))

        cfg = Config.from_settings()
        cfg.pki_dir = pki

        return cfg, pki, src

    def test_fetches_all_certs(self, pki_env):
        """FileProvider fetches and writes all 4 cert files."""
        from lib.pki import fetch_external_pki

        cfg, pki, _ = pki_env

        result = fetch_external_pki(cfg)
        assert result is True
        assert (pki / "ca.crt").exists()
        assert (pki / "issued" / "server.crt").exists()
        assert (pki / "private" / "server.key").exists()
        assert (pki / "crl.pem").exists()

    def test_server_key_has_600_perms(self, pki_env):
        """Server private key written with 0600 permissions."""
        from lib.pki import fetch_external_pki

        cfg, pki, _ = pki_env

        fetch_external_pki(cfg)
        mode = (pki / "private" / "server.key").stat().st_mode
        assert stat.S_IMODE(mode) == 0o600

    def test_server_key_is_created_0600_not_chmodded_afterwards(
        self, pki_env, monkeypatch
    ):
        """No window where the key exists with the default mode."""
        from lib.pki import fetch_external_pki

        cfg, pki, _ = pki_env
        for name in ("chmod", "fchmod"):
            monkeypatch.setattr(os, name, lambda *_args, **_kw: None)
        monkeypatch.setattr(Path, "chmod", lambda *_args, **_kw: None)
        previous = os.umask(0)
        try:
            fetch_external_pki(cfg)
        finally:
            os.umask(previous)

        assert stat.S_IMODE((pki / "private" / "server.key").stat().st_mode) == 0o600
        assert not list((pki / "private").glob(".*.tmp"))

    def test_ca_cert_has_644_perms(self, pki_env):
        """CA cert written with 0644 permissions."""
        from lib.pki import fetch_external_pki

        cfg, pki, _ = pki_env

        fetch_external_pki(cfg)
        mode = (pki / "ca.crt").stat().st_mode
        assert stat.S_IMODE(mode) == 0o644

    @pytest.mark.parametrize("crl_path", ["", "none"], ids=["unset", "none"])
    def test_crl_optional(self, pki_env, crl_path):
        """A fetch with no CRL to ask for succeeds and writes none."""
        from lib.pki import fetch_external_pki

        cfg, pki, _ = pki_env
        cfg.secrets_crl_path = crl_path

        result = fetch_external_pki(cfg)
        assert result is True
        assert not (pki / "crl.pem").exists()

    def test_fallback_to_local_certs(self, pki_env):
        """Provider fails but local certs exist - init_pki succeeds."""
        from lib.pki import init_pki

        cfg, pki, _ = pki_env

        # Pre-populate local certs + tc.key (avoids openvpn call)
        (pki / "ca.crt").write_text(FAKE_CA)
        (pki / "issued" / "server.crt").write_text(FAKE_CERT)
        (pki / "private" / "server.key").write_text(FAKE_KEY)
        (pki / "tc.key").write_text("TC_KEY")

        # Point to nonexistent source (provider will fail)
        cfg.secrets_ca_cert_path = "/nonexistent/ca.crt"
        cfg.secrets_server_cert_path = "/nonexistent/server.crt"
        cfg.secrets_server_key_path = "/nonexistent/server.key"

        # Should not exit - falls back to local certs
        init_pki(cfg)
        assert "FAKE_CA" in (pki / "ca.crt").read_text()

    @pytest.mark.parametrize("cached_tc_key", [True, False], ids=["cached", "none"])
    def test_a_configured_shared_tc_key_is_never_minted_locally(
        self, pki_env, cached_tc_key
    ):
        """A server holding its own tc.key rejects every client its siblings issue."""
        from lib.pki import init_pki

        cfg, pki, src = pki_env
        cfg.secrets_tc_key_path = str(src / "tc.key")
        (pki / "ca.crt").write_text(FAKE_CA)
        (pki / "issued" / "server.crt").write_text(FAKE_CERT)
        (pki / "private" / "server.key").write_text(FAKE_KEY)
        if cached_tc_key:
            (pki / "tc.key").write_bytes(TC_SERVER_KEY)
        # The provider is down, so nothing is fetched.
        cfg.secrets_ca_cert_path = "/nonexistent/ca.crt"

        if cached_tc_key:
            init_pki(cfg)
            assert (pki / "tc.key").read_bytes() == TC_SERVER_KEY
        else:
            with pytest.raises(SystemExit):
                init_pki(cfg)
            assert not (pki / "tc.key").exists()

    def test_no_local_no_provider_exits(self, pki_env):
        """Provider fails AND no local certs - init_pki exits."""
        from lib.pki import init_pki

        cfg, pki, _ = pki_env

        # Point to nonexistent source
        cfg.secrets_ca_cert_path = "/nonexistent/ca.crt"
        cfg.secrets_server_cert_path = "/nonexistent/server.crt"
        cfg.secrets_server_key_path = "/nonexistent/server.key"
        cfg.secrets_crl_path = ""

        with pytest.raises(SystemExit):
            init_pki(cfg)

    @pytest.mark.parametrize(
        ("crl_path", "mounted", "warned"),
        [
            pytest.param("none", False, 1, id="none"),
            pytest.param("none", True, 0, id="none-but-mounted"),
            pytest.param("", True, 0, id="mounted"),
            pytest.param(None, False, 0, id="fetched"),
        ],
    )
    def test_a_start_without_a_crl_is_warned_of_once(
        self, pki_env, crl_path, mounted, warned
    ):
        """Without a CRL a revoked certificate still connects, and the log says so."""
        from lib.pki import init_pki
        from scalo.logger import logger

        cfg, pki, src = pki_env
        if crl_path is not None:
            cfg.secrets_crl_path = crl_path
        if mounted:
            (pki / "crl.pem").write_bytes((src / "crl.pem").read_bytes())
        (pki / "tc.key").write_bytes(TC_SERVER_KEY)
        lines: list[str] = []
        sink = logger.add(lines.append, level="WARNING", format="{message}")
        try:
            init_pki(cfg)
        finally:
            logger.remove(sink)

        said = [ln for ln in lines if "revoked certificates keep working" in ln]
        assert len(said) == warned

    def test_a_server_with_no_crl_refuses_to_start(self, pki_env):
        """The refusal names the setting and the one value that waives it."""
        from lib.pki import init_pki
        from scalo.logger import logger

        cfg, pki, _ = pki_env
        cfg.secrets_crl_path = ""
        (pki / "tc.key").write_bytes(TC_SERVER_KEY)
        lines: list[str] = []
        sink = logger.add(lines.append, level="ERROR", format="{message}")
        try:
            with pytest.raises(SystemExit):
                init_pki(cfg)
        finally:
            logger.remove(sink)

        said = "".join(lines)
        assert "CULVERT_SECRETS_CRL_PATH" in said
        assert "none" in said

    def test_none_from_the_environment_is_no_reference(self, pki_env, monkeypatch):
        """The word reaches no provider as a path, and nothing is refreshed."""
        from lib.config import Config
        from lib.pki import checks_crl, crl_refresher, crl_source

        _, pki, _ = pki_env
        monkeypatch.setenv("CULVERT_SECRETS_CRL_PATH", "none")
        cfg = Config.from_settings()
        cfg.pki_dir = pki

        assert cfg.secrets_crl_path == "none"
        assert cfg.crl_ref == ""
        assert not checks_crl(cfg)
        assert crl_refresher(cfg) is None
        assert crl_source(cfg) == "disk"

    def test_invalid_pem_not_written(self, pki_env):
        """Invalid PEM doesn't overwrite good local file."""
        from lib.pki import fetch_external_pki

        cfg, pki, src = pki_env

        # Pre-populate a good local CA cert
        (pki / "ca.crt").write_text(FAKE_CA)

        # Make source CA cert invalid PEM
        (src / "ca.crt").write_text("not valid PEM content")

        result = fetch_external_pki(cfg)
        assert result is False
        # Good local file preserved
        assert "FAKE_CA" in (pki / "ca.crt").read_text()

    @pytest.mark.parametrize("source_key", ["another_server", "missing"])
    def test_a_bad_set_writes_none_of_it(self, pki_env, issue_cert, source_key):
        """The CA and certificate are not written ahead of a key that fails."""
        from lib.pki import fetch_external_pki

        cfg, pki, src = pki_env
        if source_key == "missing":
            cfg.secrets_server_key_path = str(src / "absent.key")
        else:
            other = issue_cert("another-server")
            (src / "server.key").write_bytes(other.key_pem)

        assert fetch_external_pki(cfg) is False
        assert not (pki / "ca.crt").exists()
        assert not (pki / "issued" / "server.crt").exists()
        assert not (pki / "private" / "server.key").exists()

    def test_a_crl_the_ca_did_not_sign_is_refused(self, pki_env, write_crl):
        from lib.pki import fetch_external_pki

        cfg, pki, src = pki_env
        write_crl(src / "crl.pem", datetime.now(UTC) + timedelta(days=30))

        assert fetch_external_pki(cfg) is False
        assert not (pki / "crl.pem").exists()


class TestCrlRefresh:
    """The CRL has to keep moving, in BOTH PKI modes.

    An external CRL fetched once at startup and never again lets a certificate
    revoked at the upstream CA keep working until the container restarts.
    """

    @pytest.fixture
    def crl_env(self, tmp_path, clean_env, monkeypatch, material):
        """External-PKI config backed by real files, as the fetch tests use."""
        from lib.config import Config

        src = tmp_path / "source"
        src.mkdir()
        (src / "ca.crt").write_bytes(material.ca.cert_pem)
        (src / "server.crt").write_bytes(material.server.cert_pem)
        (src / "server.key").write_bytes(material.server.key_pem)
        (src / "crl.pem").write_bytes(material.crl)

        pki = tmp_path / "pki"
        pki.mkdir()
        (pki / "issued").mkdir()
        (pki / "private").mkdir()
        # The CA the server runs on, which a fetched CRL must be signed by.
        (pki / "ca.crt").write_bytes(material.ca.cert_pem)

        monkeypatch.setenv("CULVERT_PKI_MODE", "external")
        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "file")
        monkeypatch.setenv("CULVERT_SECRETS_CA_CERT_PATH", str(src / "ca.crt"))
        monkeypatch.setenv("CULVERT_SECRETS_SERVER_CERT_PATH", str(src / "server.crt"))
        monkeypatch.setenv("CULVERT_SECRETS_SERVER_KEY_PATH", str(src / "server.key"))
        monkeypatch.setenv("CULVERT_SECRETS_CRL_PATH", str(src / "crl.pem"))

        cfg = Config.from_settings()
        cfg.pki_dir = pki
        return cfg, pki, src

    def test_external_mode_refetches(self, crl_env):
        """External mode gets the re-fetcher, not the local regenerator."""
        from lib.pki import crl_refresher, refetch_external_crl

        cfg, _, _ = crl_env
        refresh, how = crl_refresher(cfg)
        assert refresh is refetch_external_crl
        assert "provider" in how

    def test_local_mode_regenerates(self, crl_env):
        """Local mode still regenerates from its own CA."""
        from lib.pki import crl_refresher, regenerate_local_crl

        cfg, _, _ = crl_env
        cfg.pki_mode = "local"
        refresh, how = crl_refresher(cfg)
        assert refresh is regenerate_local_crl
        assert "local CA" in how

    def test_external_without_crl_path_has_no_refresher(self, crl_env):
        """Nothing to re-fetch, and it must say so rather than pretend."""
        from lib.pki import crl_refresher

        cfg, _, _ = crl_env
        cfg.secrets_crl_path = ""
        assert crl_refresher(cfg) is None

    def test_refetch_picks_up_an_upstream_change(self, crl_env, material, write_crl):
        """A CRL updated at the provider reaches disk without a restart."""
        from lib.pki import refetch_external_crl

        cfg, pki, src = crl_env
        (pki / "crl.pem").write_bytes(material.crl)
        next_update = datetime.now(UTC) + timedelta(days=30)
        write_crl(src / "crl.pem", next_update, issuer=material.ca, revoked=[4242])

        assert refetch_external_crl(cfg) is True
        assert (pki / "crl.pem").read_bytes() == (src / "crl.pem").read_bytes()

    def test_refetch_refuses_a_crl_another_ca_signed(
        self, crl_env, material, write_crl
    ):
        """OpenVPN refuses every client against a CRL its CA did not sign."""
        from lib.pki import refetch_external_crl

        cfg, pki, src = crl_env
        (pki / "crl.pem").write_bytes(material.crl)
        write_crl(src / "crl.pem", datetime.now(UTC) + timedelta(days=30))

        assert refetch_external_crl(cfg) is False
        assert (pki / "crl.pem").read_bytes() == material.crl

    def test_refetch_keeps_the_existing_crl_when_unreachable(self, crl_env):
        """A provider that cannot be read must not blank the CRL on disk.

        Losing the CRL fails OPEN - OpenVPN would accept every revoked
        certificate - so a stale CRL is strictly better than none.
        """
        from lib.pki import refetch_external_crl

        cfg, pki, _ = crl_env
        (pki / "crl.pem").write_text(FAKE_CRL)
        cfg.secrets_crl_path = "/nonexistent/crl.pem"

        assert refetch_external_crl(cfg) is False
        assert "FAKE_CRL" in (pki / "crl.pem").read_text()

    @pytest.fixture
    def lines(self):
        """Every log line's level and message. Loguru does not reach caplog."""
        from scalo.logger import logger

        captured: list[str] = []
        sink = logger.add(captured.append, level="INFO", format="{level} {message}")
        yield captured
        logger.remove(sink)

    @staticmethod
    def _looks(manager, stop_after: int, at_each=None) -> threading.Event:
        """Count the loop's looks at the live sessions, then stop the server."""
        done = threading.Event()
        seen: list[int] = []

        def end_revoked():
            seen.append(1)
            if at_each:
                at_each(len(seen))
            if len(seen) == stop_after:
                manager.shutdown_requested = True
                done.set()

        manager.end_revoked = end_revoked
        return done

    @pytest.mark.parametrize(
        ("crl_path", "mounted", "said"),
        [
            pytest.param("", False, "no CULVERT_SECRETS_CRL_PATH", id="unset"),
            pytest.param("", True, "no CULVERT_SECRETS_CRL_PATH", id="mounted"),
            pytest.param("none", True, "CRL_PATH is none", id="waived-but-mounted"),
            # The start has already said what `none` costs.
            pytest.param("none", False, "", id="waived"),
        ],
    )
    def test_startup_without_a_refresher_names_its_reason(
        self, crl_env, material, manager, lines, crl_path, mounted, said
    ):
        from lib.pki import start_crl_refresh

        cfg, pki, _ = crl_env
        cfg.secrets_crl_path = crl_path
        if mounted:
            (pki / "crl.pem").write_bytes(material.crl)
        manager.shutdown_requested = True

        start_crl_refresh(cfg, manager)

        warned = [line for line in lines if "CULVERT_SECRETS_CRL_PATH" in line]
        assert len(warned) == bool(said), warned
        assert said in "".join(warned)

    @pytest.mark.parametrize("crl_path", ["", "none"], ids=["unset", "waived"])
    def test_a_crl_another_ca_signed_stops_the_start(
        self, crl_env, write_crl, lines, crl_path
    ):
        """The running CA's revocations would go unenforced under it."""
        from lib.pki import init_pki

        cfg, pki, _ = crl_env
        cfg.secrets_crl_path = crl_path
        write_crl(pki / "crl.pem", datetime.now(UTC) + timedelta(days=30))
        (pki / "tc.key").write_bytes(TC_SERVER_KEY)

        with pytest.raises(SystemExit):
            init_pki(cfg)

        assert any("not a CRL signed by the CA" in line for line in lines), lines

    def test_a_crl_file_that_comes_back_ends_the_outage(
        self, crl_env, material, manager, lines, monkeypatch
    ):
        """The same list as before still counts as a fetch that worked."""
        import lib.pki

        monkeypatch.setattr(lib.pki, "crl_fetch", lib.pki.CrlFetch())
        cfg, pki, src = crl_env
        (pki / "crl.pem").write_bytes(material.crl)
        (src / "crl.pem").unlink()

        def restore(look):
            if look == 2:
                (src / "crl.pem").write_bytes(material.crl)

        done = self._looks(manager, 5, at_each=restore)

        lib.pki.start_crl_refresh(cfg, manager, poll_seconds=0.05)

        assert done.wait(timeout=30)
        assert lib.pki.crl_fetch.failures == 1
        assert not lib.pki.crl_fetch.failing

    def test_an_expired_crl_is_reported_at_startup(
        self, crl_env, material, write_crl, manager, lines
    ):
        """The loop sleeps before its first pass, so startup reports the margin."""
        from lib.pki import start_crl_refresh

        cfg, pki, _ = crl_env
        expired = datetime.now(UTC) - timedelta(days=1)
        write_crl(pki / "crl.pem", expired, issuer=material.ca)
        manager.shutdown_requested = True
        start_crl_refresh(cfg, manager)
        assert any("CRL has expired" in line for line in lines), lines

    def test_a_mounted_crl_with_no_provider_path_still_ends_sessions(
        self, crl_env, material, manager
    ):
        """OpenVPN checks the CRL on disk, so the live sessions are checked too."""
        from lib.pki import start_crl_refresh

        cfg, pki, _ = crl_env
        cfg.secrets_crl_path = ""
        (pki / "crl.pem").write_bytes(material.crl)
        done = self._looks(manager, 3)

        start_crl_refresh(cfg, manager, poll_seconds=0.05)

        assert done.wait(timeout=30), "the sessions were never checked"

    @pytest.mark.parametrize(
        ("source", "provider", "hours", "poll", "applied", "refreshes", "failed"),
        [
            pytest.param(
                "revoked", "file", 1, 0.05, True, 1, 0, id="revocation_applied"
            ),
            pytest.param(
                "other_ca", "file", 1, 0.05, False, 1, 1, id="bad_crl_tried_once"
            ),
            pytest.param("empty", "file", 1, 0.05, False, 1, 1, id="empty_tried_once"),
            # Counted once for the outage, not once a look.
            pytest.param("missing", "file", 1, 0.05, False, 0, 1, id="missing"),
            pytest.param("as_on_disk", "file", 1, 0.05, True, 0, 0, id="nothing_new"),
            # Nothing is fetched early, and the sessions are still looked at.
            pytest.param(
                "revoked", "openbao", 1, 0.05, False, 0, 0, id="remote_unpolled"
            ),
            # About a tenth of a second, so each look is also a refresh.
            pytest.param("revoked", "file", 3e-5, 0, True, 5, 0, id="polling_off"),
            # No schedule still leaves the mounted file watched, and only that.
            pytest.param("revoked", "file", 0, 0.05, True, 1, 0, id="no_schedule"),
            pytest.param("revoked", "file", 0, 0, False, 0, 0, id="both_off"),
        ],
    )
    def test_a_changed_crl_file_is_taken_between_refreshes(
        self,
        crl_env,
        material,
        write_crl,
        manager,
        lines,
        source,
        provider,
        hours,
        poll,
        applied,
        refreshes,
        failed,
        monkeypatch,
    ):
        """A mounted Secret updates in place, long before the next refresh is due."""
        import lib.pki
        from lib.pki import start_crl_refresh

        monkeypatch.setattr(lib.pki, "crl_fetch", lib.pki.CrlFetch())
        cfg, pki, src = crl_env
        (pki / "crl.pem").write_bytes(material.crl)
        next_update = datetime.now(UTC) + timedelta(days=30)
        if source == "revoked":
            write_crl(src / "crl.pem", next_update, issuer=material.ca, revoked=[4242])
        elif source == "other_ca":
            write_crl(src / "crl.pem", next_update, revoked=[4242])
        elif source == "empty":
            (src / "crl.pem").write_bytes(b"")
        elif source == "missing":
            (src / "crl.pem").unlink()
        cfg.secrets_provider = provider
        running = bool(hours or poll)
        done = self._looks(manager, 5)

        start_crl_refresh(cfg, manager, interval_hours=hours, poll_seconds=poll)

        assert done.wait(timeout=30 if running else 1) is running
        assert sum("Refreshing CRL..." in line for line in lines) == refreshes
        wanted = src / "crl.pem"
        taken = (
            wanted.exists() and (pki / "crl.pem").read_bytes() == wanted.read_bytes()
        )
        assert taken is applied
        assert lib.pki.crl_fetch.failures == failed

    def test_a_crl_that_failed_to_apply_is_retried_at_the_next_poll(
        self, crl_env, material, write_crl, manager, lines
    ):
        from lib.pki import start_crl_refresh

        cfg, pki, src = crl_env
        next_update = datetime.now(UTC) + timedelta(days=30)
        write_crl(src / "crl.pem", next_update, issuer=material.ca, revoked=[4242])
        # A directory in the CRL's place makes the first write fail.
        (pki / "crl.pem").mkdir()

        def clear(look):
            if look == 1:
                (pki / "crl.pem").rmdir()

        done = self._looks(manager, 3, at_each=clear)

        start_crl_refresh(cfg, manager, interval_hours=1, poll_seconds=0.05)

        assert done.wait(timeout=30)
        assert sum("Refreshing CRL..." in line for line in lines) == 2
        assert (pki / "crl.pem").read_bytes() == (src / "crl.pem").read_bytes()

    def test_a_failed_fetch_is_retried_in_minutes_and_said_once(
        self, crl_env, material, write_crl, manager, lines, monkeypatch
    ):
        """The next scheduled fetch is a day away, too long for a revocation."""
        import lib.pki

        cfg, pki, src = crl_env
        monkeypatch.setattr(lib.pki, "crl_fetch", lib.pki.CrlFetch())
        monkeypatch.setattr(lib.pki, "CRL_RETRY_FIRST_SECONDS", 0.05)
        (src / "crl.pem").unlink()
        # The start takes the certificates and finds no list.
        assert lib.pki.fetch_external_pki(cfg)
        next_update = datetime.now(UTC) + timedelta(days=30)

        def publish(look):
            if look == 3:
                write_crl(
                    src / "crl.pem", next_update, issuer=material.ca, revoked=[4242]
                )

        done = self._looks(manager, 4, at_each=publish)

        lib.pki.start_crl_refresh(cfg, manager, interval_hours=1, poll_seconds=0)

        assert done.wait(timeout=30), "nothing was retried"
        assert (pki / "crl.pem").read_bytes() == (src / "crl.pem").read_bytes()
        # The start and three retries failed, the fourth did not.
        assert lib.pki.crl_fetch.failures == 4
        assert lib.pki.crl_fetch.failing is False
        errors = [ln for ln in lines if ln.startswith("ERROR")]
        assert len(errors) == 1 and "CRL could not be fetched" in errors[0], lines
        assert sum("CRL fetch works again" in ln for ln in lines) == 1

    def test_the_expiry_is_still_said_through_a_long_outage(
        self, crl_env, manager, monkeypatch
    ):
        """The list on disk can run out while the provider is away."""
        import lib.pki

        cfg, _pki, src = crl_env
        monkeypatch.setattr(lib.pki, "crl_fetch", lib.pki.CrlFetch())
        monkeypatch.setattr(lib.pki, "CRL_RETRY_FIRST_SECONDS", 0.05)
        said = []
        monkeypatch.setattr(lib.pki, "log_crl_expiry", said.append)
        (src / "crl.pem").unlink()
        assert lib.pki.fetch_external_pki(cfg)
        done = self._looks(manager, 6)

        # A quarter of a second stands for the day between scheduled fetches.
        lib.pki.start_crl_refresh(cfg, manager, interval_hours=0.25 / 3600)

        assert done.wait(timeout=30), "nothing was retried"
        # Once at the start of the refresh, and again while the outage lasts.
        assert len(said) >= 2

    @pytest.mark.parametrize(
        ("failures", "least", "most"),
        [
            (1, 48, 72),
            (2, 96, 144),
            (3, 192, 288),
            (4, 384, 576),
            (5, 720, 900),
            (40, 720, 900),
        ],
    )
    def test_the_wait_doubles_to_a_quarter_hour_and_is_spread(
        self, failures, least, most
    ):
        from lib.pki import crl_retry_seconds

        waits = [crl_retry_seconds(failures) for _ in range(50)]

        assert all(least <= wait <= most for wait in waits), waits
        assert len(set(waits)) > 1, "every server would retry at the same moment"

    def test_an_openssl_that_cannot_run_does_not_end_the_checks(
        self, crl_env, material, manager, monkeypatch, tmp_path
    ):
        from lib.pki import start_crl_refresh

        cfg, pki, _ = crl_env
        (pki / "crl.pem").write_bytes(material.crl)
        done = self._looks(manager, 3)

        start_crl_refresh(cfg, manager, interval_hours=3e-5, poll_seconds=0)
        monkeypatch.setenv("PATH", str(tmp_path))

        assert done.wait(timeout=30), "one failed openssl ended the loop"

    @pytest.mark.parametrize("path", ["refresh", "start"])
    @pytest.mark.parametrize(
        ("held", "offered", "taken"),
        [
            pytest.param({"number": 5}, {"number": 6}, True, id="higher-number"),
            pytest.param({"number": 6}, {"number": 5}, False, id="lower-number"),
            pytest.param({"age": 2}, {"age": 1}, True, id="issued-later"),
            pytest.param({"age": 1}, {"age": 2}, False, id="issued-earlier"),
            pytest.param(
                {"number": 6, "expired": True},
                {"number": 5},
                False,
                id="expired-list-kept",
            ),
            pytest.param(
                {"number": 6, "other_ca": True},
                {"number": 1},
                True,
                id="the-ca-was-replaced",
            ),
        ],
    )
    def test_a_list_never_goes_back(
        self,
        crl_env,
        material,
        write_crl,
        lines,
        monkeypatch,
        path,
        held,
        offered,
        taken,
    ):
        """An older list would admit the clients revoked since it was issued."""
        import lib.pki
        from lib.pki import fetch_external_pki, refetch_external_crl

        monkeypatch.setattr(lib.pki, "crl_fetch", lib.pki.CrlFetch())
        cfg, pki, src = crl_env

        def write(dest, number=None, age=1, expired=False, other_ca=False):
            days = -1 if expired else 30
            write_crl(
                dest,
                datetime.now(UTC) + timedelta(days=days),
                issuer=None if other_ca else material.ca,
                issued=datetime.now(UTC) - timedelta(days=age + 2),
                number=number,
            )

        write(pki / "crl.pem", **held)
        write(src / "crl.pem", **offered)
        before = (pki / "crl.pem").read_bytes()

        if path == "refresh":
            assert refetch_external_crl(cfg) is taken
        else:
            assert fetch_external_pki(cfg)

        want = (src / "crl.pem").read_bytes() if taken else before
        assert (pki / "crl.pem").read_bytes() == want
        refused = [ln for ln in lines if "older than the CRL in use" in ln]
        assert len(refused) == (not taken), lines
        assert all(ln.startswith("ERROR") for ln in refused)

    def test_an_older_polled_list_is_refused_once(
        self, crl_env, material, write_crl, manager, lines, monkeypatch
    ):
        """A list that can't land waits for the file to change."""
        import lib.pki

        monkeypatch.setattr(lib.pki, "crl_fetch", lib.pki.CrlFetch())
        cfg, pki, src = crl_env
        expiry = datetime.now(UTC) + timedelta(days=30)
        write_crl(pki / "crl.pem", expiry, issuer=material.ca, number=6)
        (src / "crl.pem").write_bytes((pki / "crl.pem").read_bytes())
        held = (pki / "crl.pem").read_bytes()

        def publish(look):
            if look == 1:
                write_crl(src / "crl.pem", expiry, issuer=material.ca, number=5)

        done = self._looks(manager, 6, at_each=publish)

        lib.pki.start_crl_refresh(cfg, manager, poll_seconds=0.05)

        assert done.wait(timeout=30)
        assert (pki / "crl.pem").read_bytes() == held
        assert sum("older than the CRL in use" in ln for ln in lines) == 1, lines

    def test_lists_with_the_same_marks_in_one_file_are_read_together(
        self, issue_cert, write_crl, tmp_path
    ):
        """OpenVPN reads both, so both lists' serials and the sooner expiry count."""
        from lib.pki import crl_next_update_time, revoked_serials

        ca = issue_cert("root", is_ca=True)
        (tmp_path / "ca.crt").write_bytes(ca.cert_pem)
        issued = datetime.now(UTC).replace(microsecond=0) - timedelta(days=2)
        soon = issued + timedelta(days=5)
        parts = []
        for expiry, serial in ((soon + timedelta(days=30), 1), (soon, 2)):
            write_crl(
                tmp_path / "part",
                expiry,
                issuer=ca,
                issued=issued,
                revoked=[serial],
            )
            parts.append((tmp_path / "part").read_bytes())
        (tmp_path / "crl.pem").write_bytes(b"".join(parts))

        assert sorted(serial for _, serial in revoked_serials(tmp_path) or ()) == [1, 2]
        assert crl_next_update_time(tmp_path) == soon

    def test_two_cas_of_one_name_keep_a_list_each(
        self, issue_cert, write_crl, tmp_path
    ):
        """A CA renewed under its name signs with a new key, and both lists hold."""
        from cryptography.hazmat.primitives import hashes
        from lib.pki import crl_problem, crl_rollback, read_crls, revoked_serials

        old, new = (issue_cert("root", is_ca=True) for _ in range(2))
        ca_file = tmp_path / "ca.crt"
        ca_file.write_bytes(old.cert_pem + new.cert_pem)
        expiry = datetime.now(UTC) + timedelta(days=30)
        parts = []
        for ca, number, serials in ((old, 50, [100]), (new, 1, [100, 200])):
            write_crl(
                tmp_path / "part", expiry, issuer=ca, number=number, revoked=serials
            )
            parts.append((tmp_path / "part").read_bytes())
        both = b"".join(parts)
        (tmp_path / "crl.pem").write_bytes(both)

        assert crl_problem(both, ca_file) is None
        by_old, by_new = (
            ca.cert.fingerprint(hashes.SHA256()).hex() for ca in (old, new)
        )
        assert revoked_serials(tmp_path) == {
            (by_old, 100),
            (by_new, 100),
            (by_new, 200),
        }
        # Dropping either CA's list is a step back.
        for alone in parts:
            left = read_crls(alone, ca_file)[0]
            back = crl_rollback(left, read_crls(both, ca_file)[0])
            assert "has no list from" in str(back)

    @pytest.mark.parametrize(
        ("offered", "taken"),
        [
            pytest.param([1, 2], True, id="one-more"),
            pytest.param([2], False, id="one-dropped"),
        ],
    )
    def test_two_lists_with_the_same_marks_lose_no_revocation(
        self, crl_env, material, write_crl, offered, taken
    ):
        """With no number and one issue time, neither is the newer."""
        from lib.pki import install_crl

        cfg, pki, src = crl_env
        issued = datetime.now(UTC) - timedelta(days=2)
        expiry = issued + timedelta(days=30)
        for path, serials in ((pki / "crl.pem", [1]), (src / "crl.pem", offered)):
            write_crl(path, expiry, issuer=material.ca, issued=issued, revoked=serials)

        refusal = install_crl(cfg, (src / "crl.pem").read_bytes())

        assert (refusal is None) is taken, refusal

    def test_the_held_list_is_read_under_the_lock(
        self, crl_env, material, write_crl, tmp_path
    ):
        """Two fetches at once must not put the older list back."""
        from lib.pki import install_crl
        from lib.process import exclusive_lock

        cfg, pki, _ = crl_env
        expiry = datetime.now(UTC) + timedelta(days=30)
        lists = {}
        for number in (1, 2, 3):
            path = tmp_path / f"list-{number}"
            write_crl(path, expiry, issuer=material.ca, number=number)
            lists[number] = path.read_bytes()
        (pki / "crl.pem").write_bytes(lists[1])
        said = []
        late = threading.Thread(
            target=lambda: said.append(install_crl(cfg, lists[2])), daemon=True
        )

        with exclusive_lock(pki / "crl.lock"):
            late.start()
            late.join(timeout=0.5)
            assert late.is_alive(), "it went ahead without the lock"
            (pki / "crl.pem").write_bytes(lists[3])
        late.join(timeout=30)

        assert said and "older than the CRL in use" in said[0], said
        assert (pki / "crl.pem").read_bytes() == lists[3]

    def test_each_cas_newest_list_and_earliest_expiry_count(
        self, issue_cert, write_crl, tmp_path
    ):
        """A second CA's list can run out first, and one CA's can be there twice."""
        from lib.pki import crl_next_update_time, revoked_serials

        root, sub = (issue_cert(name, is_ca=True) for name in ("root", "sub"))
        (tmp_path / "ca.crt").write_bytes(root.cert_pem + sub.cert_pem)
        soon = datetime.now(UTC).replace(microsecond=0) + timedelta(days=3)
        later = soon + timedelta(days=30)
        parts = []
        for ca, expiry, number, serial in (
            (root, later, 2, 22),
            (root, later, 1, 11),
            (sub, soon, 1, 33),
        ):
            write_crl(
                tmp_path / "part", expiry, issuer=ca, number=number, revoked=[serial]
            )
            parts.append((tmp_path / "part").read_bytes())
        (tmp_path / "crl.pem").write_bytes(b"".join(parts))

        assert crl_next_update_time(tmp_path) == soon
        serials = sorted(serial for _, serial in revoked_serials(tmp_path) or ())
        assert serials == [22, 33]

    def test_the_served_list_has_to_catch_up_with_the_newest_seen(
        self, crl_env, material, write_crl, lines
    ):
        """An older list stays reported through a second, newer-but-still-old one."""
        from lib.pki import ServedCrl

        cfg, pki, _ = crl_env
        expiry = datetime.now(UTC) + timedelta(days=30)
        crl = pki / "crl.pem"
        write_crl(crl, expiry, issuer=material.ca, number=6)
        served = ServedCrl(cfg)

        for number in (4, 5):
            write_crl(crl, expiry, issuer=material.ca, number=number)
            served.look()
        assert sum("older than the CRL in use" in ln for ln in lines) == 2, lines
        assert not any("good CRL again" in ln for ln in lines), lines

        write_crl(crl, expiry, issuer=material.ca, number=6)
        served.look()

        assert any("good CRL again" in ln for ln in lines), lines

    @pytest.mark.parametrize(
        ("number", "other_ca", "empty", "bad_key", "taken"),
        [
            pytest.param(5, False, False, False, False, id="older"),
            pytest.param(7, True, False, False, False, id="another-cas"),
            pytest.param(7, False, True, False, False, id="empty"),
            pytest.param(5, False, False, True, False, id="older-with-a-bad-key"),
            # Only the key is wrong, so the poll still takes the list.
            pytest.param(7, False, False, True, True, id="newer-with-a-bad-key"),
        ],
    )
    def test_a_list_the_start_rejected_is_counted_once(
        self,
        crl_env,
        material,
        write_crl,
        manager,
        monkeypatch,
        number,
        other_ca,
        empty,
        bad_key,
        taken,
    ):
        """The first poll finds the same file, and leaves it."""
        import lib.pki

        monkeypatch.setattr(lib.pki, "crl_fetch", lib.pki.CrlFetch())
        cfg, pki, src = crl_env
        expiry = datetime.now(UTC) + timedelta(days=30)
        write_crl(pki / "crl.pem", expiry, issuer=material.ca, number=6)
        issuer = None if other_ca else material.ca
        write_crl(src / "crl.pem", expiry, issuer=issuer, number=number)
        if empty:
            (src / "crl.pem").write_bytes(b"")
        if bad_key:
            (src / "server.key").write_bytes(material.ca.key_pem)
        lib.pki.fetch_external_pki(cfg)
        done = self._looks(manager, 4)

        lib.pki.start_crl_refresh(cfg, manager, poll_seconds=0.05)

        assert done.wait(timeout=30)
        assert lib.pki.crl_fetch.failures == 1
        applied = (pki / "crl.pem").read_bytes() == (src / "crl.pem").read_bytes()
        assert applied is taken

    @pytest.mark.parametrize(
        ("shape", "problem", "revoked"),
        [
            pytest.param("der", "not a whole PEM CRL", None, id="der"),
            pytest.param(
                "cut", "not a whole PEM CRL", None, id="second-list-cut-short"
            ),
            pytest.param("forged", "not a CRL signed", None, id="our-name-not-our-key"),
            pytest.param("stranger", "not a CRL signed", None, id="no-list-of-ours"),
            pytest.param("foreign", None, [4242], id="an-extra-cas-list"),
            pytest.param("two", None, [4242, 5151], id="both-lists-ours"),
        ],
    )
    def test_a_file_openvpn_would_misread_is_refused(
        self, issue_cert, write_crl, tmp_path, shape, problem, revoked
    ):
        """OpenVPN reads PEM only, and every list in the file."""
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from lib.pki import crl_problem, revoked_serials

        expiry = datetime.now(UTC) + timedelta(days=30)
        ours, sub, foreign, forger = (
            issue_cert(name, is_ca=True) for name in ("root", "sub", "other", "root")
        )
        (tmp_path / "ca.crt").write_bytes(ours.cert_pem + sub.cert_pem)
        lists = {}
        for name, ca, serial in (
            ("first", ours, 4242),
            ("second", sub, 5151),
            ("foreign", foreign, 6161),
            ("forged", forger, 7171),
        ):
            write_crl(tmp_path / name, expiry, issuer=ca, revoked=[serial])
            lists[name] = (tmp_path / name).read_bytes()
        crl = {
            "der": x509.load_pem_x509_crl(lists["first"]).public_bytes(
                serialization.Encoding.DER
            ),
            "cut": lists["first"] + lists["second"][:200],
            "forged": lists["forged"],
            "stranger": lists["foreign"],
            "foreign": lists["first"] + lists["foreign"],
            "two": lists["first"] + lists["second"],
        }[shape]
        (tmp_path / "crl.pem").write_bytes(crl)

        found = crl_problem(crl, tmp_path / "ca.crt")

        assert (found is None) == (problem is None), found
        assert problem is None or problem in str(found)
        read = revoked_serials(tmp_path)
        assert (None if read is None else sorted(n for _, n in read)) == revoked

    @pytest.mark.parametrize(
        ("change", "said"),
        [
            pytest.param("gone", "is gone or can't be read", id="gone"),
            pytest.param("garbage", "not a whole PEM CRL", id="garbage"),
            pytest.param("older", "clients revoked since are admitted", id="older"),
            pytest.param("newer", None, id="newer"),
        ],
    )
    def test_the_list_openvpn_reads_is_checked_when_it_changes(
        self, crl_env, material, write_crl, manager, lines, change, said
    ):
        """OpenVPN reads it at each handshake, whoever wrote it."""
        from lib.pki import start_crl_refresh

        cfg, pki, _ = crl_env
        cfg.secrets_crl_path = ""
        expiry = datetime.now(UTC) + timedelta(days=30)
        crl = pki / "crl.pem"
        write_crl(crl, expiry, issuer=material.ca, number=6)

        def swap(look):
            if look != 1:
                return
            if change == "gone":
                crl.unlink()
            elif change == "garbage":
                crl.write_text("half a li", encoding="utf-8")
            else:
                number = 5 if change == "older" else 7
                write_crl(crl, expiry, issuer=material.ca, number=number)

        done = self._looks(manager, 5, at_each=swap)

        start_crl_refresh(cfg, manager, poll_seconds=0.05)

        assert done.wait(timeout=30)
        errors = [ln for ln in lines if ln.startswith("ERROR")]
        assert len(errors) == (said is not None), errors
        assert said is None or said in errors[0]

    @pytest.mark.parametrize("back", [True, False], ids=["file-back", "still-gone"])
    def test_an_outage_from_the_start_is_counted_once(
        self, crl_env, material, manager, monkeypatch, back
    ):
        """A start that found no file, then a poll of the same outage."""
        import lib.pki

        monkeypatch.setattr(lib.pki, "crl_fetch", lib.pki.CrlFetch())
        cfg, pki, src = crl_env
        (pki / "crl.pem").write_bytes(material.crl)
        (src / "crl.pem").unlink()
        assert lib.pki.fetch_external_pki(cfg)
        if back:
            (src / "crl.pem").write_bytes(material.crl)
        done = self._looks(manager, 4)

        lib.pki.start_crl_refresh(cfg, manager, poll_seconds=0.05)

        assert done.wait(timeout=30)
        assert lib.pki.crl_fetch.failures == 1
        assert lib.pki.crl_fetch.failing is not back

    def test_a_list_that_cannot_be_read_stops_the_start(self, crl_env, material, lines):
        from lib.pki import init_pki

        cfg, pki, _ = crl_env
        cfg.secrets_crl_path = ""
        # A regular file that fails every read, for root too.
        (pki / "crl.pem").symlink_to("/proc/self/mem")
        (pki / "tc.key").write_bytes(TC_SERVER_KEY)

        with pytest.raises(SystemExit):
            init_pki(cfg)

        assert any("it can't be read" in line for line in lines), lines


class TestRegenerateLocalCrl:
    """Every regeneration carries the configured lifetime and stays readable.

    After a restart over an existing PKI nothing initialises it, so no
    EASYRSA_CRL_DAYS is in the environment and Easy-RSA would fall back to its
    own 180 days unless the lifetime is passed explicitly.
    """

    @pytest.fixture
    def local_cfg(self, tmp_path, clean_env, monkeypatch):
        """Local-PKI config from the cascade, as the server builds it."""
        from lib.config import Config

        pki = tmp_path / "pki"
        pki.mkdir()
        monkeypatch.setenv("CULVERT_PKI_MODE", "local")
        monkeypatch.setenv("CULVERT_CRL_DAYS", "30")
        cfg = Config.from_settings()
        cfg.pki_dir = pki
        return cfg

    @staticmethod
    def _record(cfg) -> dict:
        import json

        return json.loads((cfg.pki_dir / "crl.pem").read_text(encoding="utf-8"))

    def test_two_easyrsa_runs_never_share_the_pki(self, local_cfg, easyrsa):
        """The server's refresh and revoke-client rewrite the same index files."""
        from concurrent.futures import ThreadPoolExecutor

        from lib.pki import regenerate_local_crl

        # Fails when another run of it is still inside the PKI.
        (easyrsa / "easyrsa").write_text(
            '#!/bin/sh\nmkdir "$EASYRSA_PKI/busy" || exit 1\nsleep 0.3\n'
            ': > "$EASYRSA_PKI/crl.pem"\nrmdir "$EASYRSA_PKI/busy"\n',
            encoding="utf-8",
        )

        with ThreadPoolExecutor(2) as pool:
            ran = list(pool.map(regenerate_local_crl, [local_cfg, local_cfg]))

        assert ran == [True, True]

    def test_the_refresh_loop_passes_the_configured_lifetime(self, local_cfg, easyrsa):
        """A process that never initialised the PKI still gets CULVERT_CRL_DAYS."""
        from lib.pki import crl_refresher

        refresh, _ = crl_refresher(local_cfg)
        assert refresh(local_cfg) is True
        assert self._record(local_cfg)["crl_days"] == "30"

    def test_unset_lifetime_is_180_days(self, local_cfg, easyrsa, monkeypatch):
        from lib.config import Config
        from lib.pki import regenerate_local_crl

        monkeypatch.delenv("CULVERT_CRL_DAYS")
        cfg = Config.from_settings()
        cfg.pki_dir = local_cfg.pki_dir
        assert regenerate_local_crl(cfg) is True
        assert self._record(cfg)["crl_days"] == "180"

    def test_a_new_crl_is_readable_by_openvpn(self, local_cfg, easyrsa):
        """gen-crl creates crl.pem 0600. OpenVPN reads it as nobody."""
        from lib.pki import regenerate_local_crl

        assert not (local_cfg.pki_dir / "crl.pem").exists()
        assert regenerate_local_crl(local_cfg) is True
        mode = stat.S_IMODE((local_cfg.pki_dir / "crl.pem").stat().st_mode)
        assert mode == 0o644

    def test_a_failure_leaves_the_existing_crl_alone(
        self, local_cfg, easyrsa, monkeypatch
    ):
        from lib.pki import regenerate_local_crl

        crl = local_cfg.pki_dir / "crl.pem"
        crl.write_text(FAKE_CRL)
        crl.chmod(0o600)
        monkeypatch.setenv("FAKE_EASYRSA_FAIL", "gen-crl")
        assert regenerate_local_crl(local_cfg) is False
        assert crl.read_text() == FAKE_CRL
        assert stat.S_IMODE(crl.stat().st_mode) == 0o600


class TestCrlExpiry:
    """The CRL's remaining life has to be observable.

    A refresh that fails is survivable while there is life left, and an
    outage once nextUpdate passes - so "did the refresh work" is the wrong
    question to alert on. Nothing measured the margin, which is how a
    refresh that had never once succeeded went unnoticed until the CRL
    aged out and OpenVPN began refusing every client.
    """

    def test_reports_remaining_life(self, tmp_path, write_crl):
        """A CRL good for another 30 days reports about 30 days."""
        from lib.pki import crl_seconds_until_expiry

        write_crl(
            tmp_path / "crl.pem",
            datetime.now(UTC) + timedelta(days=30),
        )

        remaining = crl_seconds_until_expiry(tmp_path)
        assert remaining is not None
        assert 29.9 < remaining / 86400 < 30.1

    def test_goes_negative_once_expired(self, tmp_path, write_crl):
        """An expired CRL reports negative, not None and not zero.

        This is the state that refuses every client, so it has to be
        distinguishable from "no CRL" and from "expires today".
        """
        from lib.pki import crl_seconds_until_expiry

        write_crl(
            tmp_path / "crl.pem",
            datetime.now(UTC) - timedelta(days=3),
        )

        remaining = crl_seconds_until_expiry(tmp_path)
        assert remaining is not None
        assert -3.1 < remaining / 86400 < -2.9

    def test_survives_a_single_digit_day(self, tmp_path, write_crl):
        """openssl pads a single-digit day to two columns ("Aug  4")."""
        from lib.pki import crl_seconds_until_expiry

        # A day-of-month under 10, whatever today is.
        target = datetime.now(UTC) + timedelta(days=30)
        while target.day > 9:
            target += timedelta(days=1)
        write_crl(tmp_path / "crl.pem", target)

        remaining = crl_seconds_until_expiry(tmp_path)
        assert remaining is not None
        assert remaining > 0

    def test_none_when_there_is_no_crl(self, tmp_path):
        """No CRL is not an expiry of zero."""
        from lib.pki import crl_seconds_until_expiry

        assert crl_seconds_until_expiry(tmp_path) is None

    def test_none_when_the_crl_is_unreadable(self, tmp_path):
        """Garbage in the CRL file must not crash the refresh loop."""
        from lib.pki import crl_seconds_until_expiry

        (tmp_path / "crl.pem").write_text("not a CRL")
        assert crl_seconds_until_expiry(tmp_path) is None

    @pytest.fixture
    def local_cfg(self, tmp_path, clean_env, monkeypatch):
        """Local-PKI config pointed at a real, empty PKI dir."""
        from lib.config import Config

        pki = tmp_path / "pki"
        pki.mkdir()
        monkeypatch.setenv("CULVERT_PKI_MODE", "local")

        cfg = Config.from_settings()
        cfg.pki_dir = pki
        return cfg, pki

    def test_log_reports_the_margin(self, local_cfg, write_crl):
        """log_crl_expiry hands back the margin it logged."""
        from lib.pki import log_crl_expiry

        cfg, pki = local_cfg
        write_crl(
            pki / "crl.pem",
            datetime.now(UTC) + timedelta(days=45),
        )

        remaining = log_crl_expiry(cfg)
        assert remaining is not None
        assert 44.9 < remaining / 86400 < 45.1

    def test_log_tolerates_a_missing_crl(self, local_cfg):
        """Nothing to report is not a crash."""
        from lib.pki import log_crl_expiry

        cfg, _ = local_cfg
        assert log_crl_expiry(cfg) is None


class TestLocalPkiNeverDestroysKeyMaterial:
    """`init_pki_local` must never issue `easyrsa init-pki`, in any spelling.

    That command removes the PKI directory before recreating it, and 3.2.x
    gives no way to opt out. Two ways it hurts: the directory is a volume
    mount, so the removal fails and the container will not start, and where it
    could succeed it takes the CA with it. This function is reached with a
    HALF-built PKI too, since `init_pki` skips it only when the CA, the server
    certificate and the tls-crypt key are ALL present - so a CA that lost its
    tls-crypt key lands here.

    Asserted on the commands actually issued, because that is where the damage
    would be done. All init-pki creates is three directories we make ourselves.
    """

    @pytest.fixture
    def local_cfg(self, tmp_path, clean_env, monkeypatch):
        from lib.config import Config

        monkeypatch.setenv("CULVERT_PKI_MODE", "local")
        cfg = Config.from_settings()
        cfg.pki_dir = tmp_path / "pki"
        return cfg

    @staticmethod
    def _run_init(monkeypatch, cfg, commands: list | None = None) -> list[str]:
        """Run init_pki_local with easy-rsa stubbed out. Return its commands."""
        import lib.pki as pki_mod

        # The easy-rsa install path is hardcoded and absent off-container, so
        # the function would exit before reaching the decision under test.
        real_exists = Path.exists
        monkeypatch.setattr(
            Path,
            "exists",
            lambda self: (
                True if str(self) == "/usr/share/easy-rsa" else real_exists(self)
            ),
        )

        # With easy-rsa stubbed nothing is actually written, so the trailing
        # permission pass has no files to chmod. Not what is under test.
        monkeypatch.setattr(Path, "chmod", lambda self, mode: None)

        commands = [] if commands is None else commands
        monkeypatch.setattr(pki_mod, "run", lambda cmd, **kw: commands.append(cmd))
        monkeypatch.setattr(pki_mod, "generate_tc_key", lambda *a, **kw: None)
        # init_pki_local exports Easy-RSA's settings into os.environ, where they
        # would otherwise outlive this test and reach every later one.
        saved = os.environ.copy()
        try:
            pki_mod.init_pki_local(cfg)
        finally:
            os.environ.clear()
            os.environ.update(saved)
        return commands

    def test_init_pki_is_never_issued_on_a_fresh_directory(
        self, local_cfg, monkeypatch
    ):
        """Not even the first start may call it - the mount cannot be removed."""
        commands = self._run_init(monkeypatch, local_cfg)
        assert not any("init-pki" in c for c in commands), (
            "init-pki was issued. easy-rsa 3.2.x removes the PKI directory"
            " first, which fails outright on a volume mount and stops the"
            f" container starting: {commands}"
        )

    @pytest.mark.parametrize("held", ["ca.crt", "private/ca.key", "private/server.key"])
    def test_a_held_ca_or_server_key_stops_a_rebuild(
        self, local_cfg, monkeypatch, held
    ):
        """build-ca replaces a ca.crt with no ca.key, and gen-req replaces server.key."""
        self._local_pki(local_cfg, held)
        commands: list = []

        with pytest.raises(SystemExit):
            self._run_init(monkeypatch, local_cfg, commands)

        assert commands == []
        assert (local_cfg.pki_dir / held).read_text(encoding="utf-8") == held

    def test_the_ca_is_still_built(self, local_cfg, monkeypatch):
        """Dropping init-pki must not stop the PKI being created.

        build-ca needs the three directories, which we now make ourselves.
        """
        commands = self._run_init(monkeypatch, local_cfg)
        assert any("build-ca" in c for c in commands), f"no CA was built: {commands}"
        for name in ("issued", "private", "reqs"):
            assert (local_cfg.pki_dir / name).is_dir(), (
                f"{name}/ was not created, so build-ca has nothing to write into"
            )

    @staticmethod
    def _local_pki(cfg, *names: str) -> None:
        for name in names:
            path = cfg.pki_dir / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name, encoding="utf-8")

    def test_a_complete_pki_is_left_alone(self, local_cfg, monkeypatch):
        """A restart must reuse the CA every issued client already trusts."""
        import lib.pki as pki_mod

        self._local_pki(local_cfg, "ca.crt", "issued/server.crt", "tc.key")

        def rebuild(cfg):
            raise AssertionError("a complete local PKI was rebuilt")

        monkeypatch.setattr(pki_mod, "init_pki_local", rebuild)
        pki_mod.init_pki(local_cfg)
        assert (local_cfg.pki_dir / "ca.crt").read_text(encoding="utf-8") == "ca.crt"

    def test_a_pki_missing_its_tls_crypt_key_is_completed(self, local_cfg, monkeypatch):
        import lib.pki as pki_mod

        self._local_pki(local_cfg, "ca.crt", "issued/server.crt")
        completed = []
        monkeypatch.setattr(pki_mod, "init_pki_local", completed.append)
        pki_mod.init_pki(local_cfg)
        assert completed == [local_cfg]


TC_CLIENT_KEY = "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAAAA\n-----END OpenVPN tls-crypt-v2 client key-----\n"
PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n"


@pytest.mark.parametrize(
    ("old", "new", "old_after", "new_after"),
    [
        (TC_CLIENT_KEY, None, None, TC_CLIENT_KEY),
        (TC_CLIENT_KEY, "minted\n", TC_CLIENT_KEY, "minted\n"),
        (None, TC_CLIENT_KEY, None, TC_CLIENT_KEY),
        (PRIVATE_KEY, None, PRIVATE_KEY, None),
    ],
    ids=[
        "old-only-moves",
        "both-untouched",
        "new-only-untouched",
        "other-clients-key-stays",
    ],
)
def test_migrate_client_tc_keys(tmp_path, old, new, old_after, new_after):
    """A key from before the move is carried over once, never re-minted or overwritten."""
    old_path = tmp_path / "private" / "alice-tc.key"
    new_path = tmp_path / "tls-crypt-v2" / "alice.key"
    for path, content in ((old_path, old), (new_path, new)):
        if content is not None:
            path.parent.mkdir(exist_ok=True)
            path.write_text(content, encoding="utf-8")
            path.chmod(0o600)

    migrate_client_tc_keys(tmp_path)
    migrate_client_tc_keys(tmp_path)

    for path, expected in ((old_path, old_after), (new_path, new_after)):
        if expected is None:
            assert not path.exists()
        else:
            assert path.read_text(encoding="utf-8") == expected
            assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_migrate_client_tc_keys_without_a_private_dir(tmp_path):
    """A fresh PKI has nothing to carry over."""
    migrate_client_tc_keys(tmp_path)
    assert not (tmp_path / "tls-crypt-v2").exists()
