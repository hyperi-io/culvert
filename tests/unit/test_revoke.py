#  Project:      culvert
#  File:         test_revoke.py
#  Purpose:      Tests that revocation cannot report success it did not achieve
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Revocation must never report a client revoked while it still has access.

Two ways that can happen, both covered here:

- the live peer removal failing was caught alongside "wg is not installed" and
  logged as an inactive interface, after which the function returned True;
- the regenerated server config was written under the PKI directory rather than
  the path the server reads, so a restart brought the revoked peer back.
"""

import importlib.util
import json
import stat
import subprocess
from pathlib import Path

import pytest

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


class TestLivePeerRemoval:
    """The kernel holds the peer list, so this is what ends a live tunnel."""

    def test_missing_peer_returns_false(self, revoke):
        assert revoke.revoke_wireguard_client("nobody") is False

    def test_absent_interface_is_not_a_failure(self, revoke, monkeypatch):
        """No wg0 means nothing live to remove - revocation still proceeds."""
        _add_peer(revoke)
        monkeypatch.setattr(revoke, "_wg_interface_up", lambda: False)
        assert revoke.revoke_wireguard_client("alice") is True

    def test_refused_removal_raises_instead_of_reporting_success(
        self, revoke, monkeypatch
    ):
        """A live interface that refuses the removal must abort.

        This is the fail-open case: the client's tunnel is still up, so
        reporting it revoked tells the operator access is gone when it is not.
        """
        _add_peer(revoke)
        monkeypatch.setattr(revoke, "_wg_interface_up", lambda: True)
        monkeypatch.setattr(
            revoke.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess(
                a[0] if a else [], 1, "", "Unable to modify interface: Access denied"
            ),
        )
        with pytest.raises(revoke.RevocationError, match="still live"):
            revoke.revoke_wireguard_client("alice")

    def test_peer_file_survives_a_refused_removal(self, revoke, monkeypatch):
        """Aborting must not leave the PKI half-dismantled.

        Deleting the peer file while the live peer remains would make the client
        invisible to a retry while its tunnel kept working.
        """
        peer = _add_peer(revoke)
        monkeypatch.setattr(revoke, "_wg_interface_up", lambda: True)
        monkeypatch.setattr(
            revoke.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], 1, "", "denied"),
        )
        with pytest.raises(revoke.RevocationError):
            revoke.revoke_wireguard_client("alice")
        assert peer.exists(), (
            "the peer key was deleted despite the live removal failing, so a"
            " retry can no longer find the client it needs to revoke"
        )


class TestRevocationPersists:
    """A revocation that a restart undoes is not a revocation."""

    def test_server_config_is_written_where_the_server_reads_it(
        self, revoke, tmp_path, monkeypatch
    ):
        """The regenerated config must land on cfg.wg_conf.

        Writing it under the PKI directory instead left the revoked peer in the
        file the server loads, so the peer came back on the next restart -
        silently, because the revoke itself reported success.
        """
        import lib.config

        _add_peer(revoke)
        monkeypatch.setattr(revoke, "_wg_interface_up", lambda: False)

        wg_dir = revoke.PKI_DIR / "wireguard"
        (wg_dir / "server_private.key").write_text("privkey=\n", encoding="utf-8")

        server_conf_path = tmp_path / "server" / "wg0.conf"
        server_conf_path.parent.mkdir()
        real_from_settings = lib.config.Config.from_settings

        def fake_from_settings(*args, **kwargs):
            cfg = real_from_settings(*args, **kwargs)
            cfg.wg_conf = server_conf_path
            return cfg

        monkeypatch.setattr(
            lib.config.Config, "from_settings", staticmethod(fake_from_settings)
        )

        assert revoke.revoke_wireguard_client("alice") is True
        assert server_conf_path.exists(), (
            "the server config the running server reads was not rewritten, so a"
            " restart restores the revoked peer"
        )
        assert not (wg_dir / "wg0.conf").exists(), (
            "the config was written under the PKI directory, which nothing reads"
        )


class TestInterfaceDetection:
    """ "wg is not installed" and "wg0 refused the change" are different faults."""

    def test_missing_wg_binary_reads_as_no_interface(self, revoke, monkeypatch):
        def boom(*a, **kw):
            raise FileNotFoundError("wg")

        monkeypatch.setattr(revoke.subprocess, "run", boom)
        assert revoke._wg_interface_up() is False

    def test_nonzero_wg_show_reads_as_no_interface(self, revoke, monkeypatch):
        monkeypatch.setattr(
            revoke.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], 1),
        )
        assert revoke._wg_interface_up() is False

    def test_zero_wg_show_reads_as_up(self, revoke, monkeypatch):
        monkeypatch.setattr(
            revoke.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], 0),
        )
        assert revoke._wg_interface_up() is True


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

    @pytest.mark.parametrize("protocol", ["wireguard", "all"])
    def test_a_shared_wireguard_key_revokes_nothing_here(
        self, cli, revoke, monkeypatch, protocol
    ):
        """The peers file is the only peer list, so a local removal means nothing."""
        peer = _add_peer(revoke)
        monkeypatch.setenv("CULVERT_PKI_MODE", "external")
        monkeypatch.setenv("CULVERT_SECRETS_WG_SERVER_KEY_PATH", "wg/key")
        monkeypatch.setenv("CULVERT_SECRETS_WG_PEERS_PATH", "wg/peers")
        with pytest.raises(SystemExit) as exc_info:
            cli("--protocol", protocol, "alice")
        assert exc_info.value.code == 1
        assert peer.exists()
        assert not cli.server_conf.exists()

    def test_refused_live_removal_exits_non_zero(self, cli, revoke, monkeypatch):
        """The operator must learn the client still has access."""
        _add_peer(revoke)
        monkeypatch.setattr(revoke, "_wg_interface_up", lambda: True)
        monkeypatch.setattr(
            revoke.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess([], 1, "", "denied"),
        )
        with pytest.raises(SystemExit) as exc_info:
            cli("--protocol", "wireguard", "alice")
        assert exc_info.value.code == 1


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
        monkeypatch.setattr(cli.module, "EASYRSA_DIR", easyrsa)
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

    def test_a_failed_regeneration_exits_1(self, alice, monkeypatch):
        """A revocation the CRL does not yet carry is not enforced."""
        monkeypatch.setenv("FAKE_EASYRSA_FAIL", "gen-crl")
        with pytest.raises(SystemExit) as exc_info:
            alice("--protocol", "openvpn", "alice")
        assert exc_info.value.code == 1
        assert not (alice.pki / "crl.pem").exists()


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
