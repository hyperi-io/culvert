#  Project:      culvert
#  File:         test_wireguard_keys.py
#  Purpose:      Unit tests for WireGuard key management and IP allocation
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

import base64
import json
import stat
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "scripts"))

from lib.config import Config
from lib.wg_shared import (
    Peer,
    PeersFileError,
    cached_peer_names,
    load_shared_identity,
    parse_peers,
    parse_server_key,
    refresh_peers,
    setup_shared_wireguard,
)
from lib.wireguard import (
    WireGuardSyncError,
    allocate_peer_ip,
    deallocate_peer_ip,
    generate_server_config,
    generate_server_keys,
    load_or_generate_client_keys,
    sync_running_interface,
    validate_subnets_no_overlap,
)

FAKE_PRIVATE = "cFakePrivateKeyBase64EncodedValue000000000000="
FAKE_PUBLIC = "cFakePublicKeyBase64EncodedValueX000000000000="
FAKE_PRIVATE_2 = "cSecondPrivateKeyBase64EncodedValue000000000="
FAKE_PUBLIC_2 = "cSecondPublicKeyBase64EncodedValueX0000000000="


@pytest.fixture()
def pki_dir(tmp_path: Path) -> Path:
    """Provide a temporary PKI directory."""
    pki = tmp_path / "pki"
    pki.mkdir()
    return pki


class TestGenerateServerKeys:
    """Tests for generate_server_keys."""

    def test_creates_keys_when_missing(self, pki_dir: Path) -> None:
        """Keys are generated and written to disk with correct permissions."""
        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            mock_co.side_effect = [
                FAKE_PRIVATE.encode(),
                FAKE_PUBLIC.encode(),
            ]
            private, public = generate_server_keys(pki_dir)

        assert private == FAKE_PRIVATE
        assert public == FAKE_PUBLIC

        priv_path = pki_dir / "wireguard" / "server_private.key"
        pub_path = pki_dir / "wireguard" / "server_public.key"
        assert priv_path.exists()
        assert pub_path.exists()
        assert priv_path.read_text().strip() == FAKE_PRIVATE
        assert pub_path.read_text().strip() == FAKE_PUBLIC

        # Private key should have 0600 permissions
        mode = priv_path.stat().st_mode
        assert stat.S_IMODE(mode) == 0o600

    def test_creates_peers_directory(self, pki_dir: Path) -> None:
        """Peers subdirectory is created alongside keys."""
        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            mock_co.side_effect = [
                FAKE_PRIVATE.encode(),
                FAKE_PUBLIC.encode(),
            ]
            generate_server_keys(pki_dir)

        peers_dir = pki_dir / "wireguard" / "peers"
        assert peers_dir.is_dir()

    def test_reuses_existing_keys(self, pki_dir: Path) -> None:
        """Existing keys are read from disk, not regenerated."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)
        (wg_dir / "server_private.key").write_text(FAKE_PRIVATE + "\n")
        (wg_dir / "server_public.key").write_text(FAKE_PUBLIC + "\n")

        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            private, public = generate_server_keys(pki_dir)
            mock_co.assert_not_called()

        assert private == FAKE_PRIVATE
        assert public == FAKE_PUBLIC


class TestLoadOrGenerateClientKeys:
    """Tests for load_or_generate_client_keys (idempotent client identity)."""

    def _peers(self, pki_dir: Path) -> Path:
        return pki_dir / "wireguard" / "peers"

    def test_generates_and_persists_when_missing(self, pki_dir: Path) -> None:
        """First call mints a keypair and persists the private key at 0600."""
        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            mock_co.side_effect = [FAKE_PRIVATE.encode(), FAKE_PUBLIC.encode()]
            private, public = load_or_generate_client_keys(pki_dir, "alice")

        assert (private, public) == (FAKE_PRIVATE, FAKE_PUBLIC)
        key_path = self._peers(pki_dir) / "alice.key"
        pub_path = self._peers(pki_dir) / "alice.pub"
        assert key_path.read_text().strip() == FAKE_PRIVATE
        assert pub_path.read_text().strip() == FAKE_PUBLIC
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

    def test_reuses_existing_key_without_regenerating(self, pki_dir: Path) -> None:
        """A stored key is reused. No new keypair is minted (identity retained)."""
        peers = self._peers(pki_dir)
        peers.mkdir(parents=True)
        (peers / "alice.key").write_text(FAKE_PRIVATE + "\n")

        # Only the derive-public call (wg pubkey) should run. Never wg genkey.
        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            mock_co.return_value = FAKE_PUBLIC.encode()
            private, public = load_or_generate_client_keys(pki_dir, "alice")
            assert mock_co.call_count == 1
            assert mock_co.call_args.args[0] == ["wg", "pubkey"]

        assert private == FAKE_PRIVATE
        assert public == FAKE_PUBLIC

    def test_reuse_self_heals_missing_public(self, pki_dir: Path) -> None:
        """Reuse rewrites the .pub from the private key if it went missing."""
        peers = self._peers(pki_dir)
        peers.mkdir(parents=True)
        (peers / "alice.key").write_text(FAKE_PRIVATE + "\n")

        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            mock_co.return_value = FAKE_PUBLIC.encode()
            load_or_generate_client_keys(pki_dir, "alice")

        assert (peers / "alice.pub").read_text().strip() == FAKE_PUBLIC

    def test_rotate_replaces_the_stored_key(self, pki_dir: Path) -> None:
        """rotate=True mints a fresh keypair even when one exists."""
        peers = self._peers(pki_dir)
        peers.mkdir(parents=True)
        (peers / "alice.key").write_text(FAKE_PRIVATE + "\n")

        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            mock_co.side_effect = [FAKE_PRIVATE_2.encode(), FAKE_PUBLIC_2.encode()]
            private, public = load_or_generate_client_keys(
                pki_dir, "alice", rotate=True
            )

        assert (private, public) == (FAKE_PRIVATE_2, FAKE_PUBLIC_2)
        assert (peers / "alice.key").read_text().strip() == FAKE_PRIVATE_2

    def test_reuse_survives_across_repeated_calls(self, pki_dir: Path) -> None:
        """Repeated default calls return the same identity (restart-safe)."""
        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            mock_co.side_effect = [FAKE_PRIVATE.encode(), FAKE_PUBLIC.encode()]
            first = load_or_generate_client_keys(pki_dir, "alice")

        with patch("lib.wireguard.subprocess.check_output") as mock_co:
            mock_co.return_value = FAKE_PUBLIC.encode()
            second = load_or_generate_client_keys(pki_dir, "alice")

        assert first == second


class TestAllocatePeerIp:
    """Tests for allocate_peer_ip."""

    def test_assigns_first_ip_at_dot_2(self, pki_dir: Path) -> None:
        """First client gets .2 since .1 is reserved for the server."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        ip = allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")
        assert ip == "10.8.0.2"

    def test_assigns_sequential_ips(self, pki_dir: Path) -> None:
        """Multiple clients get sequential addresses."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        ip1 = allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")
        ip2 = allocate_peer_ip(pki_dir, "10.8.0.0/24", "bob")
        ip3 = allocate_peer_ip(pki_dir, "10.8.0.0/24", "charlie")

        assert ip1 == "10.8.0.2"
        assert ip2 == "10.8.0.3"
        assert ip3 == "10.8.0.4"

    def test_skips_server_ip(self, pki_dir: Path) -> None:
        """The .1 address is never allocated to a client."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        # Allocate all IPs in a /30 (only .1, .2 are hosts)
        ip = allocate_peer_ip(pki_dir, "10.8.0.0/30", "alice")
        assert ip == "10.8.0.2"

    def test_raises_when_exhausted(self, pki_dir: Path) -> None:
        """RuntimeError raised when no IPs remain."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        # /30 has hosts .1 and .2 only; .1 is server
        allocate_peer_ip(pki_dir, "10.8.0.0/30", "alice")

        with pytest.raises(RuntimeError, match="No available IPs"):
            allocate_peer_ip(pki_dir, "10.8.0.0/30", "bob")

    def test_persists_allocations_to_json(self, pki_dir: Path) -> None:
        """Allocations are written to allocations.json."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")

        alloc_file = wg_dir / "allocations.json"
        assert alloc_file.exists()
        data = json.loads(alloc_file.read_text())
        assert data["alice"] == "10.8.0.2"

    @pytest.mark.parametrize(
        "change",
        [
            pytest.param(
                lambda pki: allocate_peer_ip(pki, "10.8.0.0/24", "bob"), id="allocate"
            ),
            pytest.param(lambda pki: deallocate_peer_ip(pki, "alice"), id="deallocate"),
        ],
    )
    def test_a_failed_write_keeps_the_previous_allocations(
        self, pki_dir: Path, monkeypatch, change
    ) -> None:
        """A write that dies part way must not leave a truncated allocations.json.

        Every later issue, revoke and server start parses it, so a half-written
        file stops WireGuard for every client.
        """
        import os

        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)
        allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")
        alloc_file = wg_dir / "allocations.json"
        before = alloc_file.read_text()

        def disk_full(fd):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(os, "fsync", disk_full)
        with pytest.raises(OSError, match="No space left"):
            change(pki_dir)

        assert alloc_file.read_text() == before
        assert sorted(p.name for p in wg_dir.iterdir()) == [
            "allocations.json",
            "allocations.lock",
        ]

    def test_concurrent_allocations_do_not_collide(self, pki_dir: Path) -> None:
        """Parallel allocations get unique IPs and leave valid JSON (flock)."""
        import threading

        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        results: list[str] = []
        errors: list[Exception] = []

        def worker(name: str) -> None:
            try:
                results.append(allocate_peer_ip(pki_dir, "10.8.0.0/24", name))
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(f"client{i}",)) for i in range(12)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        assert len(set(results)) == len(results)  # every IP unique
        alloc = json.loads((wg_dir / "allocations.json").read_text())
        assert len(alloc) == 12

    def test_reallocating_same_name_is_idempotent(self, pki_dir: Path) -> None:
        """Allocating an existing name returns its current IP, not a new one."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        first = allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")
        again = allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")
        assert first == again


class TestDeallocatePeerIp:
    """Tests for deallocate_peer_ip."""

    def test_frees_allocated_ip(self, pki_dir: Path) -> None:
        """Deallocated IP is removed from the allocations file."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")
        allocate_peer_ip(pki_dir, "10.8.0.0/24", "bob")

        freed = deallocate_peer_ip(pki_dir, "alice")
        assert freed == "10.8.0.2"

        data = json.loads((wg_dir / "allocations.json").read_text())
        assert "alice" not in data
        assert "bob" in data

    def test_freed_ip_is_reused(self, pki_dir: Path) -> None:
        """A deallocated IP can be reassigned to a new client."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)

        allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")
        allocate_peer_ip(pki_dir, "10.8.0.0/24", "bob")
        deallocate_peer_ip(pki_dir, "alice")

        ip = allocate_peer_ip(pki_dir, "10.8.0.0/24", "charlie")
        assert ip == "10.8.0.2"

    def test_returns_none_for_unknown_client(self, pki_dir: Path) -> None:
        """Deallocating an unknown client returns None."""
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)
        alloc_file = wg_dir / "allocations.json"
        alloc_file.write_text("{}\n")

        result = deallocate_peer_ip(pki_dir, "nonexistent")
        assert result is None

    def test_returns_none_when_no_file(self, pki_dir: Path) -> None:
        """Deallocating when no allocations file exists returns None."""
        result = deallocate_peer_ip(pki_dir, "anyone")
        assert result is None


class TestValidateSubnetsNoOverlap:
    """Tests for validate_subnets_no_overlap."""

    def test_no_overlap(self) -> None:
        """Non-overlapping subnets produce no errors."""
        subnets = [
            ("vpn", "10.8.0.0/24"),
            ("mgmt", "10.9.0.0/24"),
        ]
        errors = validate_subnets_no_overlap(subnets)
        assert errors == []

    def test_detects_overlap(self) -> None:
        """Overlapping subnets produce an error message."""
        subnets = [
            ("vpn", "10.8.0.0/24"),
            ("other", "10.8.0.0/25"),
        ]
        errors = validate_subnets_no_overlap(subnets)
        assert len(errors) == 1
        assert "overlap" in errors[0].lower()
        assert "vpn" in errors[0]
        assert "other" in errors[0]

    def test_detects_invalid_subnet(self) -> None:
        """Invalid CIDR notation produces an error message."""
        subnets = [
            ("bad", "not-a-cidr"),
            ("good", "10.0.0.0/24"),
        ]
        errors = validate_subnets_no_overlap(subnets)
        assert len(errors) == 1
        assert "Invalid subnet" in errors[0]
        assert "bad" in errors[0]

    def test_multiple_overlaps(self) -> None:
        """Multiple overlapping pairs each produce an error."""
        subnets = [
            ("a", "10.0.0.0/16"),
            ("b", "10.0.1.0/24"),
            ("c", "10.0.2.0/24"),
        ]
        errors = validate_subnets_no_overlap(subnets)
        assert len(errors) == 2


class TestSyncRunningInterface:
    """Issuing a config before the server runs has no interface to update."""

    def test_missing_wg_binary_means_nothing_to_sync(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A host without WireGuard tools must not crash generate-client."""
        conf = tmp_path / "wg0.conf"
        conf.write_text("[Interface]\n", encoding="utf-8")
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
        assert sync_running_interface(conf) is False
        assert not conf.with_suffix(".syncconf").exists()


NET = "10.8.3.0/24"


def _key(fill: str) -> str:
    return base64.b64encode(fill.encode() * 32).decode()


KEY_A = _key("a")
KEY_B = _key("b")
SERVER_KEY = _key("s")


def _peer(key: str = KEY_A, address: str = "10.8.3.2/32", name: str = "alice"):
    return f"# {name}\n[Peer]\nPublicKey = {key}\nAllowedIPs = {address}\n"


class TestParsePeers:
    """The file comes from outside the server, so it may name peers and no more."""

    def test_reads_the_blocks_culvert_writes(self, pki_dir: Path) -> None:
        """An operator moving to the peers file copies them out of wg0.conf."""
        wg_dir = pki_dir / "wireguard"
        (wg_dir / "peers").mkdir(parents=True)
        (wg_dir / "peers" / "alice.2.pub").write_text(KEY_A, encoding="utf-8")
        alloc = wg_dir / "allocations.json"
        alloc.write_text('{"alice.2": "10.8.3.2"}', encoding="utf-8")
        conf = generate_server_config(
            SERVER_KEY, NET, 51820, 1420, wg_dir / "peers", alloc
        )
        blocks = conf[conf.index("# alice.2") :]
        assert parse_peers(blocks.encode(), NET) == [Peer("alice.2", KEY_A, "10.8.3.2")]

    @pytest.mark.parametrize(
        ("text", "names"),
        [
            pytest.param("# nobody yet\n\n", [], id="comments-only"),
            pytest.param(_peer().replace("\n", "\r\n"), ["alice"], id="crlf"),
            pytest.param("\ufeff" + _peer(), ["alice"], id="bom"),
            pytest.param(
                f"# header\n\n[Peer]\nPublicKey={KEY_A}\nAllowedIPs=10.8.3.2/32",
                [None],
                id="no-name",
            ),
            pytest.param(_peer(name='a"} x{'), [None], id="unusable-name"),
            pytest.param(
                _peer() + "\n" + _peer(KEY_B, "10.8.3.3/32", "bob"),
                ["alice", "bob"],
                id="two",
            ),
        ],
    )
    def test_accepted(self, text: str, names: list) -> None:
        assert [peer.name for peer in parse_peers(text.encode(), NET)] == names

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param(_peer() + "PostUp = touch /tmp/x\n", id="postup"),
            pytest.param(_peer() + "Endpoint = 192.0.2.1:51820\n", id="endpoint"),
            pytest.param(_peer() + f"PresharedKey = {KEY_B}\n", id="preshared"),
            pytest.param(_peer() + "PersistentKeepalive = 5\n", id="keepalive"),
            pytest.param("[Interface]\nListenPort = 1\n" + _peer(), id="interface"),
            pytest.param(_peer() + "# x\u2028PostUp = x\n", id="unicode-newline"),
            pytest.param(f"PublicKey = {KEY_A}\n" + _peer(KEY_B), id="before-peer"),
            pytest.param(_peer() + f"PublicKey = {KEY_B}\n", id="second-key"),
            pytest.param(_peer() + "AllowedIPs = 10.8.3.9/32\n", id="second-ips"),
            pytest.param("[Peer]\nAllowedIPs = 10.8.3.2/32\n", id="no-key"),
            pytest.param(f"[Peer]\nPublicKey = {KEY_A}\n", id="no-ips"),
            pytest.param(_peer(key="not-a-key"), id="bad-key"),
            pytest.param(_peer(key=KEY_A + " # alice"), id="trailing-comment"),
            pytest.param(_peer(address="10.8.3.2"), id="no-prefix"),
            pytest.param(_peer(address="10.8.3.0/24"), id="wide"),
            pytest.param(_peer(address="10.8.3.2/32, 10.8.3.4/32"), id="two-ips"),
            pytest.param(_peer(address="fd00::2/128"), id="ipv6"),
            pytest.param(_peer(address="10.9.0.2/32"), id="outside"),
            pytest.param(_peer(address="10.8.3.0/32"), id="network"),
            pytest.param(_peer(address="10.8.3.255/32"), id="broadcast"),
            pytest.param(_peer(address="10.8.3.1/32"), id="server"),
            pytest.param(_peer() + _peer(address="10.8.3.3/32"), id="dup-key"),
            pytest.param(_peer() + _peer(KEY_B), id="dup-address"),
            # The last character's spare bits differ, and the 32 bytes do not.
            pytest.param(
                _peer() + _peer(KEY_A[:-2] + "F=", "10.8.3.3/32"), id="dup-bytes"
            ),
        ],
    )
    def test_refused_whole(self, text: str) -> None:
        with pytest.raises(PeersFileError):
            parse_peers((_peer(KEY_B, "10.8.3.200/32") + text).encode(), NET)

    @pytest.mark.parametrize(
        "data",
        [
            pytest.param(f"PrivateKey = {SERVER_KEY}\n".encode(), id="setting"),
            pytest.param(f"{SERVER_KEY}\n".encode(), id="bare"),
            pytest.param(_peer(address=SERVER_KEY).encode(), id="as-address"),
            pytest.param(b"\xff\xfe", id="not-utf8"),
            pytest.param(b"", id="zero-bytes"),
            pytest.param(b" \r\n\t\n", id="whitespace-only"),
        ],
    )
    def test_a_refusal_never_quotes_the_file(self, data: bytes) -> None:
        with pytest.raises(PeersFileError) as exc_info:
            parse_peers(data, NET)
        assert SERVER_KEY not in str(exc_info.value)

    @pytest.mark.parametrize("data", [b"", b"short=", f"{KEY_A}\n{KEY_B}".encode()])
    def test_a_bad_server_key_is_refused(self, data: bytes) -> None:
        with pytest.raises(ValueError, match="not a base64 WireGuard private key"):
            parse_server_key(data)


class TestSharedIdentity:
    """Key and peers from the file provider, with the last good copy kept."""

    @pytest.fixture
    def shared(self, tmp_path, pki_dir, clean_env, monkeypatch, wg_tools):
        source = tmp_path / "source"
        source.mkdir()
        (source / "key").write_text(SERVER_KEY + "\n", encoding="utf-8")
        (source / "peers").write_text(_peer(), encoding="utf-8")
        monkeypatch.setenv("CULVERT_PKI_MODE", "external")
        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "file")
        monkeypatch.setenv("CULVERT_SECRETS_WG_SERVER_KEY_PATH", str(source / "key"))
        monkeypatch.setenv("CULVERT_SECRETS_WG_PEERS_PATH", str(source / "peers"))
        monkeypatch.setenv("FAKE_WG_SYNCED", str(tmp_path / "synced"))
        cfg = Config.from_settings()
        cfg.pki_dir = pki_dir
        cfg.wg_conf = tmp_path / "wg0.conf"
        return cfg, source, tmp_path / "synced"

    def test_loads_and_keeps_a_private_copy(self, shared) -> None:
        cfg, _, _ = shared
        live, peers = load_shared_identity(cfg)
        assert (live.private_key, peers) == (
            SERVER_KEY,
            [Peer("alice", KEY_A, "10.8.3.2")],
        )
        cache = cfg.pki_dir / "wireguard" / "shared"
        for name in ("server.key", "peers.conf"):
            assert stat.S_IMODE((cache / name).stat().st_mode) == 0o600
        assert not (cfg.pki_dir / "wireguard" / "server_private.key").exists()

    @pytest.mark.parametrize("broken", [None, "PostUp = x\n"], ids=["gone", "bad"])
    def test_a_start_falls_back_to_the_last_good_copy(self, shared, broken) -> None:
        cfg, source, _ = shared
        load_shared_identity(cfg)
        if broken is None:
            (source / "key").unlink()
            (source / "peers").unlink()
        else:
            (source / "key").write_text(broken, encoding="utf-8")
            (source / "peers").write_text(broken, encoding="utf-8")
        live, peers = load_shared_identity(cfg)
        assert (live.private_key, live.applied) == (SERVER_KEY, _peer().encode())
        assert [p.public_key for p in peers] == [KEY_A]

    @pytest.mark.parametrize("missing", ["key", "peers"])
    def test_a_start_with_nothing_usable_exits(self, shared, missing) -> None:
        cfg, source, _ = shared
        (source / missing).unlink()
        with pytest.raises(SystemExit):
            load_shared_identity(cfg)
        assert not (cfg.pki_dir / "wireguard" / "server_private.key").exists()

    def test_a_removed_peer_leaves_the_interface(self, shared) -> None:
        cfg, source, synced = shared
        live = setup_shared_wireguard(cfg)
        (source / "peers").write_text(_peer(KEY_B, "10.8.3.3/32", "bob"))
        refresh_peers(cfg, live)
        applied = synced.read_text(encoding="utf-8")
        assert KEY_B in applied
        assert KEY_A not in applied
        assert KEY_A not in cfg.wg_conf.read_text(encoding="utf-8")
        assert cached_peer_names(cfg) == {KEY_B: "bob"}
        assert not list(cfg.wg_conf.parent.glob("*.syncconf"))

    def test_every_instance_on_one_pki_dir_applies_a_change(
        self, shared, tmp_path, monkeypatch
    ) -> None:
        """The first instance to apply a file must not hide it from the second."""
        first, source, _ = shared
        second = Config.from_settings()
        second.pki_dir = first.pki_dir
        second.wg_conf = tmp_path / "second-wg0.conf"
        first_live = setup_shared_wireguard(first)
        second_live = setup_shared_wireguard(second)
        (source / "peers").write_text(_peer(KEY_B, "10.8.3.3/32", "bob"))
        refresh_peers(first, first_live)
        synced = tmp_path / "second-synced"
        monkeypatch.setenv("FAKE_WG_SYNCED", str(synced))
        refresh_peers(second, second_live)
        assert KEY_A not in second.wg_conf.read_text(encoding="utf-8")
        assert KEY_A not in synced.read_text(encoding="utf-8")

    def test_an_unchanged_file_is_not_applied_again(self, shared) -> None:
        cfg, _, synced = shared
        live = setup_shared_wireguard(cfg)
        refresh_peers(cfg, live)
        assert not synced.exists()

    @pytest.mark.parametrize(
        "change",
        [None, _peer() + "PostUp = x\n", "", " \n\n"],
        ids=["gone", "bad", "empty", "blank"],
    )
    def test_a_bad_or_missing_file_keeps_the_last_list(self, shared, change) -> None:
        cfg, source, synced = shared
        live = setup_shared_wireguard(cfg)
        if change is None:
            (source / "peers").unlink()
        else:
            (source / "peers").write_text(change, encoding="utf-8")
        for _ in range(2):
            refresh_peers(cfg, live)
            assert live.rejected == (None if change is None else change.encode())
        assert live.applied == _peer().encode()
        assert not synced.exists()
        assert cached_peer_names(cfg) == {KEY_A: "alice"}

    def test_a_refused_sync_is_tried_again(self, shared, monkeypatch) -> None:
        cfg, source, synced = shared
        live = setup_shared_wireguard(cfg)
        (source / "peers").write_text("# nobody\n", encoding="utf-8")
        monkeypatch.setenv("FAKE_WG_SYNC_FAIL", "1")
        with pytest.raises(WireGuardSyncError):
            refresh_peers(cfg, live)
        monkeypatch.delenv("FAKE_WG_SYNC_FAIL")
        refresh_peers(cfg, live)
        assert "[Peer]" not in synced.read_text(encoding="utf-8")
        assert cached_peer_names(cfg) == {}
