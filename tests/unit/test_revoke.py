#  Project:      culvert
#  File:         test_revoke.py
#  Purpose:      Tests that revocation cannot report success it did not achieve
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""revoke-client's files, CRL and refusals.

Revoking against a running wg0: tests/e2e/test_kernel_wireguard.py.
"""

import importlib.util
import json
import stat
from pathlib import Path

import pytest
from scalo.logger import logger

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "revoke-client.py"


def _module():
    """Load revoke-client.py, whose filename is not a valid module name."""
    spec = importlib.util.spec_from_file_location("revoke_client_script", SCRIPT)
    assert spec is not None and spec.loader is not None, f"cannot load {SCRIPT}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def revoke(tmp_path, monkeypatch):
    """revoke-client with its PKI and output directories pointed at tmp_path."""
    module = _module()
    pki = tmp_path / "pki"
    (pki / "wireguard" / "peers").mkdir(parents=True)
    (tmp_path / "clients").mkdir()
    monkeypatch.setattr(module, "PKI_DIR", pki)
    monkeypatch.setattr(module, "OUTPUT_DIR", tmp_path / "clients")
    return module


def _add_peer(revoke, name: str = "alice") -> Path:
    """Create the peer public key file that marks a client as existing."""
    path = revoke.PKI_DIR / "wireguard" / "peers" / f"{name}.pub"
    path.write_text("fakepublickey=\n", encoding="utf-8")
    return path


class TestNothingLiveToRemove:
    """The removal from a running wg0: tests/e2e/test_kernel_wireguard.py."""

    def test_missing_peer_returns_false(self, revoke):
        assert revoke.revoke_wireguard_client("nobody") is False

    def test_missing_wg_binary_reads_as_no_interface(
        self, revoke, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
        assert revoke._wg_interface_up() is False


class TestClientNameValidation:
    """A client name reaches PKI_DIR / "issued" / f"{name}.crt" unescaped.

    The validator's own table is in test_pki.py.
    """

    def test_main_refuses_before_touching_pki(self, revoke, monkeypatch):
        """main() must reject an unsafe name before any revoke_* call runs."""

        def boom(*a, **kw):
            raise AssertionError("revocation attempted with an unvalidated name")

        monkeypatch.setattr(revoke, "revoke_client", boom)
        monkeypatch.setattr(revoke, "revoke_wireguard_client", boom)
        monkeypatch.setattr("sys.argv", ["revoke-client", "../ca"])

        with pytest.raises(SystemExit) as exc_info:
            revoke.main()
        assert exc_info.value.code == 1


class Cli:
    """revoke-client's main(), plus the paths a test inspects afterwards."""

    def __init__(self, module, pki: Path, clients: Path, server_conf: Path, mp):
        self.module = module
        self.pki = pki
        self.clients = clients
        self.server_conf = server_conf
        self._monkeypatch = mp

    def __call__(self, *args: str) -> None:
        self._monkeypatch.setattr("sys.argv", ["revoke-client", *args])
        self.module.main()


@pytest.fixture
def cli(revoke, tmp_path, clean_env, monkeypatch):
    """Run revoke-client's main() with its config cascade pointed at tmp_path."""
    import lib.config

    pki = revoke.PKI_DIR
    clients = tmp_path / "clients"
    server_conf = tmp_path / "server" / "wg0.conf"
    server_conf.parent.mkdir()
    real_from_settings = lib.config.Config.from_settings

    def from_settings(*args, **kwargs):
        cfg = real_from_settings(*args, **kwargs)
        cfg.pki_dir = pki
        cfg.wg_conf = server_conf
        return cfg

    monkeypatch.setattr(lib.config.Config, "from_settings", staticmethod(from_settings))
    monkeypatch.setenv("OUTPUT_DIR", str(clients))
    monkeypatch.setattr(revoke, "_wg_interface_up", lambda: False)
    return Cli(revoke, pki, clients, server_conf, monkeypatch)


class TestListing:
    """--list names every issued client, never the server's own certificate."""

    def test_lists_clients_without_the_server(self, cli, capsys):
        issued = cli.pki / "issued"
        issued.mkdir()
        for name in ("server", "bob", "alice"):
            (issued / f"{name}.crt").write_text("cert", encoding="utf-8")

        cli("--list")
        assert capsys.readouterr().out.split() == ["alice", "bob"]

    def test_says_none_when_nothing_is_issued(self, cli, capsys):
        cli("--list")
        assert capsys.readouterr().out.split() == ["(none)"]


class TestMainRefusals:
    """Every path that revokes nothing exits non-zero."""

    def test_no_client_name_prints_usage(self, cli, capsys):
        with pytest.raises(SystemExit) as exc_info:
            cli()
        assert exc_info.value.code == 1
        assert "usage:" in capsys.readouterr().out

    def test_openvpn_unknown_client_lists_the_known_ones(self, cli, capsys):
        issued = cli.pki / "issued"
        issued.mkdir()
        (issued / "bob.crt").write_text("cert", encoding="utf-8")
        with pytest.raises(SystemExit) as exc_info:
            cli("--protocol", "openvpn", "alice")
        assert exc_info.value.code == 1
        assert capsys.readouterr().out.split() == ["bob"]

    def test_all_protocols_with_nothing_found_exits(self, cli):
        with pytest.raises(SystemExit) as exc_info:
            cli("alice")
        assert exc_info.value.code == 1

    def test_wireguard_unknown_client_exits(self, cli):
        with pytest.raises(SystemExit) as exc_info:
            cli("--protocol", "wireguard", "alice")
        assert exc_info.value.code == 1

    @pytest.mark.parametrize("protocol", ["wireguard", "all", "openvpn"])
    def test_a_shared_wireguard_key_revokes_nothing_here(
        self, cli, revoke, monkeypatch, protocol
    ):
        """The peers file is the only peer list, so a local removal means nothing."""
        peer = _add_peer(revoke)
        issued = cli.pki / "issued"
        issued.mkdir()
        (issued / "alice.crt").write_text("cert", encoding="utf-8")
        monkeypatch.setenv("CULVERT_PKI_MODE", "external")
        monkeypatch.setenv("CULVERT_SECRETS_WG_SERVER_KEY_PATH", "wg/key")
        monkeypatch.setenv("CULVERT_SECRETS_WG_PEERS_PATH", "wg/peers")
        lines: list[str] = []
        sink = logger.add(lines.append, level="ERROR", format="{message}")
        try:
            with pytest.raises(SystemExit) as exc_info:
                cli("--protocol", protocol, "alice")
        finally:
            logger.remove(sink)
        assert exc_info.value.code == 1
        assert peer.exists()
        assert not cli.server_conf.exists()
        # Neither form of --protocol helps, so none is offered.
        assert "your CA" in "".join(lines)
        assert "--protocol" not in "".join(lines)

    @pytest.mark.parametrize(
        ("crl_path", "mounted", "settings", "said"),
        [
            pytest.param(
                "/ca/crl.pem",
                False,
                {"PROVIDER": "file"},
                "reads CULVERT_SECRETS_CRL_PATH every 60 s",
                id="polled",
            ),
            pytest.param(
                "kv/crl",
                False,
                {"PROVIDER": "openbao"},
                "fetches CULVERT_SECRETS_CRL_PATH every 24 h. Run `update-crl`",
                id="scheduled",
            ),
            pytest.param(
                "kv/crl",
                False,
                {"PROVIDER": "openbao", "CRL_REFRESH_HOURS": "0"},
                "Nothing refreshes the CRL here",
                id="refresh-off",
            ),
            pytest.param("", True, {}, "rename the CA's new list", id="mounted"),
            pytest.param("none", False, {}, "checks no CRL", id="waived"),
            pytest.param(
                "none", True, {}, "only lifts the need", id="waived-but-mounted"
            ),
        ],
    )
    def test_an_external_certificate_is_revoked_at_the_ca(
        self, cli, monkeypatch, crl_path, mounted, settings, said
    ):
        """The promise made is one this server's CRL setting can keep."""
        issued = cli.pki / "issued"
        issued.mkdir()
        (issued / "alice.crt").write_text("cert", encoding="utf-8")
        if mounted:
            (cli.pki / "crl.pem").write_text("crl", encoding="utf-8")
        monkeypatch.setenv("CULVERT_PKI_MODE", "external")
        monkeypatch.setenv("CULVERT_SECRETS_CRL_PATH", crl_path)
        for name, value in settings.items():
            prefix = "CULVERT_SECRETS_" if name == "PROVIDER" else "CULVERT_"
            monkeypatch.setenv(prefix + name, value)
        lines: list[str] = []
        sink = logger.add(lines.append, level="ERROR", format="{message}")
        try:
            with pytest.raises(SystemExit) as exc_info:
                cli("--protocol", "openvpn", "alice")
        finally:
            logger.remove(sink)
        assert exc_info.value.code == 1
        assert said in "".join(lines)


class TestWireGuardRevocationScope:
    """Revoking a client removes every slot it holds and nothing of anyone else's."""

    def test_every_slot_and_its_files_go_and_other_clients_stay(self, cli, revoke):
        peers = cli.pki / "wireguard" / "peers"
        for peer, key in (
            ("alice", "AliceKey1="),
            ("alice.2", "AliceKey2="),
            ("bob", "BobKey="),
        ):
            (peers / f"{peer}.pub").write_text(key + "\n", encoding="utf-8")
            (peers / f"{peer}.key").write_text("private\n", encoding="utf-8")
        allocations = cli.pki / "wireguard" / "allocations.json"
        allocations.write_text(
            json.dumps({"alice": "10.8.3.2", "alice.2": "10.8.3.3", "bob": "10.8.3.4"})
        )
        (cli.pki / "wireguard" / "server_private.key").write_text("ServerPriv=\n")
        for name in ("alice/wg-split.conf", "alice/wg2-full.conf", "bob/wg-split.conf"):
            (cli.clients / name).parent.mkdir(exist_ok=True)
            (cli.clients / name).write_text("config", encoding="utf-8")

        cli("--protocol", "wireguard", "alice")

        assert sorted(p.name for p in peers.iterdir()) == ["bob.key", "bob.pub"]
        assert json.loads(allocations.read_text()) == {"bob": "10.8.3.4"}
        assert sorted(
            p.relative_to(cli.clients).as_posix() for p in cli.clients.rglob("*")
        ) == ["bob", "bob/wg-split.conf"]
        server = cli.server_conf.read_text(encoding="utf-8")
        assert "PublicKey = BobKey=" in server
        assert "AliceKey" not in server

    def test_post_up_and_post_down_survive_revocation(self, cli, revoke, monkeypatch):
        """Dropping them loses the operator's firewall rules at the next wg-quick up."""
        monkeypatch.setenv("CULVERT_WG_POST_UP", "iptables -A FORWARD -i wg0 -j ACCEPT")
        monkeypatch.setenv(
            "CULVERT_WG_POST_DOWN", "iptables -D FORWARD -i wg0 -j ACCEPT"
        )
        _add_peer(revoke)
        (cli.pki / "wireguard" / "server_private.key").write_text("ServerPriv=\n")

        cli("--protocol", "wireguard", "alice")

        server = cli.server_conf.read_text(encoding="utf-8")
        assert "PostUp = iptables -A FORWARD -i wg0 -j ACCEPT\n" in server
        assert "PostDown = iptables -D FORWARD -i wg0 -j ACCEPT\n" in server

    def test_a_client_whose_name_extends_alice_keeps_its_configs(self, cli, revoke):
        """Each client's WireGuard configs are its own directory, whatever the name."""
        _add_peer(revoke)
        for name in ("alice/wg-split.conf", "alice-wg-phone/wg-split.conf"):
            (cli.clients / name).parent.mkdir()
            (cli.clients / name).write_text("config", encoding="utf-8")

        cli("--protocol", "wireguard", "alice")

        assert sorted(
            p.relative_to(cli.clients).as_posix() for p in cli.clients.rglob("*")
        ) == ["alice-wg-phone", "alice-wg-phone/wg-split.conf"]

    def test_revocation_without_a_server_key_still_removes_the_peer(self, cli, revoke):
        """No server key means no config to rebuild. The peer still goes."""
        peer = _add_peer(revoke)
        cli("--protocol", "wireguard", "alice")
        assert not peer.exists()
        assert not cli.server_conf.exists()


class TestOpenVpnRevocation:
    """The OpenVPN path regenerates the CRL through lib.pki, as update-crl does."""

    @pytest.fixture
    def alice(self, cli, easyrsa, monkeypatch):
        """An issued certificate for alice, with Easy-RSA swapped for the stand-in."""
        issued = cli.pki / "issued"
        issued.mkdir()
        (issued / "alice.crt").write_text("cert", encoding="utf-8")
        return cli

    def test_the_crl_carries_the_configured_lifetime(self, alice, monkeypatch):
        """revoke-client runs in its own process, so only the config can carry it."""
        monkeypatch.setenv("CULVERT_CRL_DAYS", "30")
        alice("--protocol", "openvpn", "alice")
        crl = json.loads((alice.pki / "crl.pem").read_text(encoding="utf-8"))
        assert crl["argv"] == ["gen-crl"]
        assert crl["crl_days"] == "30"

    def test_a_new_crl_is_readable_by_openvpn(self, alice):
        alice("--protocol", "openvpn", "alice")
        assert stat.S_IMODE((alice.pki / "crl.pem").stat().st_mode) == 0o644

    def test_prints_one_line_naming_the_certificate(self, alice, capsys):
        capsys.readouterr()
        alice("--protocol", "openvpn", "alice")
        assert capsys.readouterr().out == "Revoked alice: OpenVPN certificate\n"

    def test_a_longer_clients_configs_stay(self, alice):
        """The name "alice" prefixes "alice-laptop", whose configs embed its key."""
        for name in ("alice-udp-split.ovpn", "alice-laptop-udp-split.ovpn"):
            (alice.clients / name).write_text("config", encoding="utf-8")

        alice("--protocol", "openvpn", "alice")

        assert [p.name for p in alice.clients.iterdir()] == [
            "alice-laptop-udp-split.ovpn"
        ]

    def test_live_sessions_are_ended_once_the_crl_carries_the_revocation(
        self, alice, monkeypatch, management_dir
    ):
        """Killing before the CRL is written lets the client straight back in."""
        crl = alice.pki / "crl.pem"
        crl_present = []
        server = management_dir.add(on_kill=lambda: crl_present.append(crl.exists()))
        monkeypatch.setattr(alice.module, "RUN_DIR", management_dir)
        monkeypatch.setattr(alice.module, "PASSWORD_FILE", management_dir / "no")

        alice("--protocol", "openvpn", "alice")

        # revoke-client returns before the stand-in has recorded "quit".
        assert server.handled.wait(5)
        assert server.commands == ["kill alice", "quit"]
        assert crl_present == [True]

    @pytest.mark.parametrize(
        ("old_holds", "new_holds", "old_stays"),
        [
            ("client key", None, False),
            (None, "client key", False),
            ("client key", "client key", False),
            ("private key", None, True),
        ],
        ids=[
            "old-path-only",
            "new-path-only",
            "both-paths",
            "other-clients-private-key",
        ],
    )
    def test_the_tls_crypt_key_goes_from_either_path(
        self, alice, old_holds, new_holds, old_stays
    ):
        """A key not yet moved lives in private/, where a client "alice-tc" keeps its own."""
        bodies = {
            "client key": "-----BEGIN OpenVPN tls-crypt-v2 client key-----\nAA\n",
            "private key": "-----BEGIN PRIVATE KEY-----\nAA\n",
        }
        old = alice.pki / "private" / "alice-tc.key"
        new = alice.pki / "tls-crypt-v2" / "alice.key"
        for path, holds in ((old, old_holds), (new, new_holds)):
            if holds:
                path.parent.mkdir(exist_ok=True)
                path.write_text(bodies[holds], encoding="utf-8")

        alice("--protocol", "openvpn", "alice")

        assert not new.exists()
        assert old.exists() is old_stays

    @pytest.mark.parametrize("protocol", ["openvpn", "all"])
    def test_a_failed_regeneration_exits_1(self, alice, revoke, monkeypatch, protocol):
        """A revocation the CRL does not yet carry is not enforced."""
        peer = _add_peer(revoke)
        monkeypatch.setenv("FAKE_EASYRSA_FAIL", "gen-crl")
        with pytest.raises(SystemExit) as exc_info:
            alice("--protocol", protocol, "alice")
        assert exc_info.value.code == 1
        assert not (alice.pki / "crl.pem").exists()
        # The WireGuard half still goes, with the CRL still to fix.
        assert peer.exists() is (protocol == "openvpn")


class TestResultLine:
    """A revocation prints one line naming what it removed."""

    def test_a_wireguard_only_client_is_named_as_wireguard(self, cli, capsys):
        peers = cli.pki / "wireguard" / "peers"
        (peers / "alice.pub").write_text("AliceKey1=\n", encoding="utf-8")
        (peers / "alice.key").write_text("private\n", encoding="utf-8")
        (cli.pki / "wireguard" / "server_private.key").write_text("ServerPriv=\n")
        allocations = cli.pki / "wireguard" / "allocations.json"
        allocations.write_text(json.dumps({"alice": "10.8.3.2"}))
        capsys.readouterr()

        cli("alice")

        assert capsys.readouterr().out == "Revoked alice: WireGuard peers\n"
