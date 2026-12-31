#  Project:      culvert
#  File:         test_wireguard_keys.py
#  Purpose:      Tests for WireGuard IP allocation and the shared peers file
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""The parts of the WireGuard modules that need no wg0.

Real `wg`, config sync and wg0 itself: tests/e2e/test_kernel_wireguard.py.
"""

import base64
import json
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from lib.config import Config
from lib.wg_shared import (
    Peer,
    PeersFileError,
    load_shared_identity,
    parse_peers,
    parse_server_key,
    poll_peers,
    refresh_peers,
)
from lib.wireguard import (
    allocate_peer_ip,
    deallocate_peer_ip,
    derive_public_key,
    generate_server_config,
    generate_server_keys,
    load_or_generate_client_keys,
    sync_running_interface,
    validate_subnets_no_overlap,
)
from scalo.logger import logger

SCRIPTS = Path(__file__).resolve().parents[2] / "scripts"
KEPT_KEY = base64.b64encode(b"k" * 32).decode()


def _load_alice(pki_dir: Path) -> tuple[str, str]:
    return load_or_generate_client_keys(pki_dir, "alice")


def _files(root: Path) -> dict[str, bytes]:
    """Every file under root but the locks."""
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in root.rglob("*")
        if path.is_file() and path.suffix != ".lock"
    }


def _plant(wg_dir: Path, name: str, content: bytes) -> Path:
    path = wg_dir / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def _stopped_writing(pki_dir: Path, change: str) -> None:
    """Run change in a child the kernel stops from writing past 8 bytes."""
    # The limit is per process, so a child takes it.
    script = f"""
import resource, sys
from pathlib import Path
from lib.wireguard import *

pki = Path(sys.argv[1])
hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
resource.setrlimit(resource.RLIMIT_FSIZE, (8, hard))
{change}
"""
    done = subprocess.run(
        [sys.executable, "-c", script, str(pki_dir)],
        cwd=SCRIPTS,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=60,
    )

    assert done.returncode != 0
    assert "File too large" in done.stderr, done.stderr


@pytest.fixture()
def pki_dir(tmp_path: Path) -> Path:
    """Provide a temporary PKI directory."""
    pki = tmp_path / "pki"
    pki.mkdir()
    return pki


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
            pytest.param("allocate_peer_ip(pki, '10.8.0.0/24', 'carol')", id="issue"),
            pytest.param("deallocate_peer_ip(pki, 'alice')", id="revoke"),
        ],
    )
    def test_a_failed_write_keeps_the_previous_allocations(
        self, pki_dir: Path, change: str
    ) -> None:
        """A write that dies part way must not leave a truncated allocations.json.

        Every later issue, revoke and server start parses it, so a half-written
        file stops WireGuard for every client.
        """
        wg_dir = pki_dir / "wireguard"
        wg_dir.mkdir(parents=True)
        allocate_peer_ip(pki_dir, "10.8.0.0/24", "alice")
        allocate_peer_ip(pki_dir, "10.8.0.0/24", "bob")
        alloc_file = wg_dir / "allocations.json"
        before = alloc_file.read_text()

        _stopped_writing(pki_dir, change)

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


@pytest.mark.usefixtures("wg")
class TestStoredKeys:
    """A key on disk is kept, and written whole or not at all."""

    @pytest.mark.parametrize(
        "public",
        [
            pytest.param(None, id="missing"),
            pytest.param(b"", id="empty"),
            pytest.param(b"AnotherKeysPublicHalf=\n", id="stale"),
        ],
    )
    def test_the_server_public_key_comes_from_the_private_one(
        self, pki_dir: Path, public: bytes | None
    ) -> None:
        wg_dir = pki_dir / "wireguard"
        private_path = _plant(wg_dir, "server_private.key", f"{KEPT_KEY}\n".encode())
        if public is not None:
            _plant(wg_dir, "server_public.key", public)

        derived = derive_public_key(KEPT_KEY)

        assert generate_server_keys(pki_dir) == (KEPT_KEY, derived)
        assert private_path.read_text() == f"{KEPT_KEY}\n"
        assert (wg_dir / "server_public.key").read_text() == f"{derived}\n"

    @pytest.mark.parametrize("public", [False, True], ids=["alone", "with-public"])
    @pytest.mark.parametrize(
        ("name", "load", "held"),
        [
            pytest.param(
                "server_private.key", generate_server_keys, b"", id="server-empty"
            ),
            pytest.param(
                "server_private.key",
                generate_server_keys,
                b"not-a-key\n",
                id="server-junk",
            ),
            pytest.param(
                "server_private.key",
                generate_server_keys,
                b"\xff\xfe",
                id="server-binary",
            ),
            pytest.param(
                "peers/alice.key", _load_alice, b"not-a-key\n", id="client-junk"
            ),
            pytest.param(
                "peers/alice.key", _load_alice, b"\xff\xfe", id="client-binary"
            ),
        ],
    )
    def test_a_file_holding_no_key_stops_the_run_and_is_kept(
        self, pki_dir: Path, name: str, load, held: bytes, public: bool
    ) -> None:
        wg_dir = pki_dir / "wireguard"
        path = _plant(wg_dir, name, held)
        if public:
            other = name.replace("private.key", "public.key")
            _plant(wg_dir, other.replace("alice.key", "alice.pub"), b"Public=\n")
        before = _files(wg_dir)
        said: list[str] = []
        sink = logger.add(lambda message: said.append(message.record["message"]))

        try:
            with pytest.raises(SystemExit):
                load(pki_dir)
        finally:
            logger.remove(sink)

        assert _files(wg_dir) == before
        assert any(str(path) in line for line in said), said

    @pytest.mark.parametrize("held", [b"", b"\n"], ids=["empty", "blank"])
    def test_an_empty_client_key_file_is_not_reused(
        self, pki_dir: Path, held: bytes
    ) -> None:
        wg_dir = pki_dir / "wireguard"
        key_path = _plant(wg_dir, "peers/alice.key", held)

        private, public = _load_alice(pki_dir)

        assert private
        assert key_path.read_text() == f"{private}\n"
        assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
        assert (wg_dir / "peers" / "alice.pub").read_text() == f"{public}\n"

    @pytest.mark.parametrize(
        ("held", "change"),
        [
            pytest.param(None, "generate_server_keys(pki)", id="new-server-key"),
            pytest.param(
                None, "load_or_generate_client_keys(pki, 'alice')", id="new-client-key"
            ),
            pytest.param(
                "peers/alice.key",
                "load_or_generate_client_keys(pki, 'alice', rotate=True)",
                id="rotated-client-key",
            ),
            pytest.param(
                "server_private.key", "generate_server_keys(pki)", id="server-public"
            ),
            pytest.param(
                "peers/alice.key",
                "load_or_generate_client_keys(pki, 'alice')",
                id="client-public",
            ),
        ],
    )
    def test_a_write_that_dies_leaves_no_part_of_a_key_file(
        self, pki_dir: Path, held: str | None, change: str
    ) -> None:
        wg_dir = pki_dir / "wireguard"
        (wg_dir / "peers").mkdir(parents=True)
        if held:
            _plant(wg_dir, held, f"{KEPT_KEY}\n".encode())
        before = _files(wg_dir)

        _stopped_writing(pki_dir, change)

        assert _files(wg_dir) == before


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
            # A comment inside a block names nothing, the next block included.
            pytest.param(
                f"# alice\n[Peer]\nPublicKey = {KEY_A}\n# by ops\n"
                f"AllowedIPs = 10.8.3.2/32\n[Peer]\nPublicKey = {KEY_B}\n"
                "AllowedIPs = 10.8.3.3/32\n",
                ["alice", None],
                id="comment-inside-a-block",
            ),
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
        ("text", "reason"),
        [
            pytest.param(_peer() + "PostUp = x\n", "only comments", id="postup"),
            pytest.param(
                _peer() + "Endpoint = 192.0.2.1:51820\n",
                "only comments",
                id="endpoint",
            ),
            pytest.param(
                _peer() + f"PresharedKey = {KEY_B}\n", "only comments", id="preshared"
            ),
            pytest.param(
                _peer() + "PersistentKeepalive = 5\n", "only comments", id="keepalive"
            ),
            pytest.param(
                "[Interface]\nListenPort = 1\n" + _peer(),
                "only comments",
                id="interface",
            ),
            pytest.param(
                _peer() + "# x\u2028PostUp = x\n",
                "only comments",
                id="unicode-newline",
            ),
            pytest.param(
                _peer() + f"PublicKey = {KEY_B}\n",
                "a second PublicKey",
                id="second-key",
            ),
            pytest.param(
                _peer() + "AllowedIPs = 10.8.3.9/32\n",
                "a second AllowedIPs",
                id="second-ips",
            ),
            pytest.param(
                "[Peer]\nAllowedIPs = 10.8.3.2/32\n", "needs PublicKey", id="no-key"
            ),
            pytest.param(
                f"[Peer]\nPublicKey = {KEY_A}\n", "needs PublicKey", id="no-ips"
            ),
            pytest.param(_peer(key="not-a-key"), "not a WireGuard key", id="bad-key"),
            pytest.param(
                _peer(key=KEY_A + " # alice"),
                "not a WireGuard key",
                id="trailing-comment",
            ),
            pytest.param(_peer(address="10.8.3.2"), "IPv4 /32", id="no-prefix"),
            pytest.param(_peer(address="10.8.3.0/24"), "IPv4 /32", id="wide"),
            pytest.param(
                _peer(address="10.8.3.2/32, 10.8.3.4/32"), "IPv4 /32", id="two-ips"
            ),
            pytest.param(_peer(address="fd00::2/128"), "IPv4 /32", id="ipv6"),
            pytest.param(_peer(address="10.9.0.2/32"), "not a host", id="outside"),
            pytest.param(_peer(address="10.8.3.0/32"), "not a host", id="network"),
            pytest.param(_peer(address="10.8.3.255/32"), "not a host", id="broadcast"),
            pytest.param(_peer(address="10.8.3.1/32"), "server's own", id="server"),
            pytest.param(
                _peer() + _peer(address="10.8.3.3/32"),
                "PublicKey is already",
                id="dup-key",
            ),
            pytest.param(
                _peer() + _peer(_key("c")),
                r"10\.8\.3\.2 is already",
                id="dup-address",
            ),
            # The last character's spare bits differ, and the 32 bytes do not.
            pytest.param(
                _peer() + _peer(KEY_A[:-2] + "F=", "10.8.3.3/32"),
                "PublicKey is already",
                id="dup-bytes",
            ),
        ],
    )
    def test_refused_whole(self, text: str, reason: str) -> None:
        with pytest.raises(PeersFileError, match=reason):
            parse_peers((_peer(KEY_B, "10.8.3.200/32") + text).encode(), NET)

    def test_a_key_before_any_peer_block_is_refused(self) -> None:
        with pytest.raises(PeersFileError, match=r"comes before \[Peer\]"):
            parse_peers(f"PublicKey = {KEY_A}\n".encode() + _peer().encode(), NET)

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
    def shared(self, tmp_path, pki_dir, clean_env, monkeypatch):
        source = tmp_path / "source"
        source.mkdir()
        (source / "key").write_text(SERVER_KEY + "\n", encoding="utf-8")
        (source / "peers").write_text(_peer(), encoding="utf-8")
        monkeypatch.setenv("CULVERT_PKI_MODE", "external")
        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "file")
        monkeypatch.setenv("CULVERT_SECRETS_WG_SERVER_KEY_PATH", str(source / "key"))
        monkeypatch.setenv("CULVERT_SECRETS_WG_PEERS_PATH", str(source / "peers"))
        cfg = Config.from_settings()
        cfg.pki_dir = pki_dir
        cfg.wg_conf = tmp_path / "wg0.conf"
        return cfg, source

    def test_loads_and_keeps_a_private_copy(self, shared) -> None:
        cfg, _ = shared
        live, peers = load_shared_identity(cfg)
        assert (live.private_key, peers) == (
            SERVER_KEY,
            [Peer("alice", KEY_A, "10.8.3.2")],
        )
        assert live.failures == 0
        cache = cfg.pki_dir / "wireguard" / "shared"
        for name in ("server.key", "peers.conf"):
            assert stat.S_IMODE((cache / name).stat().st_mode) == 0o600
        assert not (cfg.pki_dir / "wireguard" / "server_private.key").exists()

    @pytest.mark.parametrize("broken", [None, "PostUp = x\n"], ids=["gone", "bad"])
    def test_a_start_falls_back_to_the_last_good_copy(self, shared, broken) -> None:
        cfg, source = shared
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
        assert live.failures == 1

    def test_a_removal_is_kept_before_wg0_takes_it(
        self, shared, tmp_path, monkeypatch
    ) -> None:
        """A revoked peer must not return at a restart."""
        cfg, source = shared
        live, _ = load_shared_identity(cfg)
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
        (source / "peers").write_text(_peer(KEY_B, name="bob"), encoding="utf-8")

        refresh_peers(cfg, live)

        kept = cfg.pki_dir / "wireguard" / "shared" / "peers.conf"
        assert kept.read_text(encoding="utf-8") == _peer(KEY_B, name="bob")
        assert live.applied is None, "wg0 never took it, so try again"

        (source / "peers").write_text(_peer(), encoding="utf-8")
        assert "wg0 is not up" in (refresh_peers(cfg, live) or "")
        assert kept.read_text(encoding="utf-8") == _peer(), "the file put back is kept"

    def test_a_failure_that_stands_is_counted_each_time_and_logged_once(
        self, shared, tmp_path, monkeypatch
    ) -> None:
        cfg, source = shared
        live, _ = load_shared_identity(cfg)
        monkeypatch.setenv("PATH", str(tmp_path / "empty-bin"))
        lines: list[str] = []
        sink = logger.add(lines.append, level="INFO", format="{level} {message}")
        last = None
        counts = []
        try:
            (source / "peers").unlink()
            for _ in range(2):
                last = poll_peers(cfg, live, last)
                counts.append(live.failures)
            for text in ("PostUp = x\n", _peer(), _peer(KEY_B), _peer()):
                (source / "peers").write_text(text, encoding="utf-8")
                for _ in range(2):
                    last = poll_peers(cfg, live, last)
                    counts.append(live.failures)
        finally:
            logger.remove(sink)

        assert counts == [1, 2, 3, 4, 4, 4, 5, 6, 7, 8]
        expected = [
            ("ERROR", "Failed to fetch"),
            ("ERROR", "peers file rejected"),
            ("INFO", "refresh works again"),
            ("ERROR", "wg0 is not up"),
        ]
        for line, (level, said) in zip(lines, expected, strict=True):
            assert line.startswith(level) and said in line, line

    @pytest.mark.parametrize("missing", ["key", "peers"])
    def test_a_start_with_nothing_usable_exits(self, shared, missing) -> None:
        cfg, source = shared
        (source / missing).unlink()
        with pytest.raises(SystemExit):
            load_shared_identity(cfg)
        assert not (cfg.pki_dir / "wireguard" / "server_private.key").exists()
