#  Project:      culvert
#  File:         test_kernel_wireguard.py
#  Purpose:      WireGuard keys, config and live sync against a real interface
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""The image's own `wg`, `wg-quick` and wg0, driven by the shipped code."""

import base64
import json

import pytest
from kernel import NET, python, shell

pytestmark = [pytest.mark.e2e, pytest.mark.usefixtures("kernel")]


def _key(fill: str) -> str:
    return base64.b64encode(fill.encode() * 32).decode()


KEY_A = _key("a")
KEY_B = _key("b")
KEY_C = _key("c")
SERVER_KEY = _key("s")
# A second interface holding a UDP port, which makes `wg syncconf` fail on it.
BUSY_PORT = 40000
HOLD_PORT = (
    f"ip link add wg9 type wireguard && wg set wg9 listen-port {BUSY_PORT}"
    " && ip link set wg9 up"
)

WIREGUARD = {
    "CULVERT_PROTOCOL": "wireguard",
    "CULVERT_SERVER_CN": "vpn.example.test",
}
SHARED = {
    **WIREGUARD,
    "CULVERT_PKI_MODE": "external",
    "CULVERT_SECRETS_PROVIDER": "file",
    "CULVERT_SECRETS_WG_SERVER_KEY_PATH": "/tmp/shared/key",
    "CULVERT_SECRETS_WG_PEERS_PATH": "/tmp/shared/peers",
}
KEYS = """
from pathlib import Path

pki = cfg.pki_dir
peers = pki / "wireguard" / "peers"

def mode(path):
    return oct(path.stat().st_mode & 0o777)
"""
# Start the server on the shared identity with peer alice listed.
SHARED_START = f"""
import subprocess
from pathlib import Path

source = Path("/tmp/shared")
source.mkdir(exist_ok=True)

def block(name, key, host):
    return f"# {{name}}\\n[Peer]\\nPublicKey = {{key}}\\nAllowedIPs = 10.8.3.{{host}}/32\\n"

(source / "key").write_text("{SERVER_KEY}\\n")
(source / "peers").write_text(block("alice", "{KEY_A}", 2))
live = wg_shared.setup_shared_wireguard(cfg)
wireguard.start_wireguard(cfg)

def publish(text):
    (source / "peers").write_text(text)

def held():
    shown = subprocess.check_output(["wg", "show", "wg0", "peers"], text=True)
    return sorted(shown.split())

def mark():
    subprocess.run(
        ["wg", "set", "wg0", "peer", "{KEY_C}", "allowed-ips", "10.8.3.9/32"],
        check=True,
    )
"""


def _result(script: str, env: dict[str, str]) -> dict:
    """Run a script and return the JSON object on its last stdout line."""
    return json.loads(python(script, env).stdout.splitlines()[-1])


def _peers() -> list[str]:
    return sorted(shell(NET, "wg show wg0 peers").stdout.split())


def _state() -> str:
    """A digest of every file an issue or a revoke can change."""
    return shell(
        NET,
        "find /etc/vpn/pki/wireguard /etc/vpn/clients /etc/vpn/server/wg0.conf"
        " -type f ! -name '*.lock' | sort | xargs sha256sum",
    ).stdout


class TestKeys:
    """Keys come from `wg`, are kept, and are private on disk."""

    def test_server_keys_are_made_once(self):
        got = _result(
            KEYS
            + """
import subprocess

first = wireguard.generate_server_keys(pki)
again = wireguard.generate_server_keys(pki)
derived = subprocess.check_output(
    ["wg", "pubkey"], input=first[0], text=True
).strip()
wg_dir = pki / "wireguard"
print(json.dumps({
    "same": first == again,
    "pair": derived == first[1],
    "files": [
        (wg_dir / "server_private.key").read_text().strip() == first[0],
        (wg_dir / "server_public.key").read_text().strip() == first[1],
    ],
    "mode": mode(wg_dir / "server_private.key"),
    "peers": peers.is_dir(),
}))
""",
            WIREGUARD,
        )

        assert got == {
            "same": True,
            "pair": True,
            "files": [True, True],
            "mode": "0o600",
            "peers": True,
        }

    def test_a_client_keeps_its_key_until_rotated(self):
        got = _result(
            KEYS
            + """
load = wireguard.load_or_generate_client_keys
first = load(pki, "alice")
on_disk = (peers / "alice.key").read_text().strip() == first[0]
kept_mode = mode(peers / "alice.key")
(peers / "alice.pub").unlink()
again = load(pki, "alice")
healed = (peers / "alice.pub").read_text().strip() == first[1]
rotated = load(pki, "alice", rotate=True)
print(json.dumps({
    "on_disk": on_disk,
    "mode": kept_mode,
    "reused": again == first,
    "healed": healed,
    "rotated": rotated[0] != first[0] and rotated[1] != first[1],
    "stored": (peers / "alice.key").read_text().strip() == rotated[0],
}))
""",
            WIREGUARD,
        )

        assert got == {
            "on_disk": True,
            "mode": "0o600",
            "reused": True,
            "healed": True,
            "rotated": True,
            "stored": True,
        }


class TestLeftoverInterface:
    """A wg0 an earlier run left goes before the server starts on its namespace."""

    MARK = "ip link set dev wg0 alias culvert"
    # The key the interface runs on, and the one a server keeps.
    KEYED = "wg genkey > /tmp/held && wg set wg0 private-key /tmp/held"
    KEPT = "mkdir -p /etc/vpn/pki/wireguard/shared && cp /tmp/held /etc/vpn/pki/"
    OTHERS = "mkdir -p /etc/vpn/pki/wireguard && wg genkey > /etc/vpn/pki/"
    OWN = "mkdir -p /etc/vpn/pki/wireguard"
    OWN_KEY = "/etc/vpn/pki/wireguard/server_private.key"

    @pytest.mark.parametrize(
        ("setup", "gone"),
        [
            pytest.param(MARK, True, id="marked"),
            pytest.param("true", False, id="unmarked"),
            pytest.param("ip link set dev wg0 alias uplink", False, id="another-mark"),
        ],
    )
    def test_the_first_step_takes_only_a_marked_wg0(self, setup, gone):
        shell(NET, f"ip link add wg0 type wireguard && {setup}")

        python("wireguard.remove_marked_interface()", WIREGUARD)

        kept = shell(NET, "ip link show wg0", check=False).returncode == 0
        assert kept is not gone

    @pytest.mark.parametrize(
        ("protocol", "setup", "starts", "gone"),
        [
            pytest.param(
                "wireguard",
                f"{KEYED} && {KEPT}wireguard/server_private.key",
                True,
                True,
                id="our-key",
            ),
            pytest.param(
                "both",
                f"{KEYED} && {KEPT}wireguard/shared/server.key",
                True,
                True,
                id="our-shared-key",
            ),
            pytest.param(
                "openvpn",
                f"{KEYED} && {KEPT}wireguard/server_private.key",
                True,
                True,
                id="switched-to-openvpn",
            ),
            pytest.param("wireguard", KEYED, False, False, id="not-ours"),
            # A first start that failed leaves a key of its own behind.
            pytest.param(
                "both",
                f"{KEYED} && {OTHERS}wireguard/server_private.key",
                False,
                False,
                id="not-ours-beside-our-key",
            ),
            # As on a host's own network, where OpenVPN alone never needs wg0.
            pytest.param("openvpn", KEYED, True, False, id="not-ours-openvpn"),
            # A key file that holds no key matches nothing.
            pytest.param(
                "openvpn",
                f"{KEYED} && {OWN} && : > {OWN_KEY}",
                True,
                False,
                id="empty-key-openvpn",
            ),
            pytest.param(
                "openvpn",
                f"{KEYED} && {OWN} && echo not-a-key > {OWN_KEY}",
                True,
                False,
                id="bad-key-openvpn",
            ),
            pytest.param(
                "both",
                f"{KEYED} && {KEPT}wireguard/shared/server.key && : > {OWN_KEY}",
                True,
                True,
                id="bad-key-beside-our-shared-key",
            ),
        ],
    )
    def test_an_unmarked_wg0_goes_only_on_this_servers_key(
        self, protocol, setup, starts, gone
    ):
        shell(NET, f"ip link add wg0 type wireguard && {setup}")

        done = python(
            "wireguard.remove_leftover_interface(cfg)",
            {**WIREGUARD, "CULVERT_PROTOCOL": protocol},
            check=False,
        )

        assert (done.returncode == 0) is starts, done.stdout + done.stderr
        # A refusal names the reason, not just a crash.
        assert ("can't identify" in done.stdout + done.stderr) is not starts
        # And says that its peers are still served.
        assert ("still serving its peers" in done.stdout + done.stderr) is not starts
        kept = shell(NET, "ip link show wg0", check=False).returncode == 0
        assert kept is not gone

    def test_the_mark_is_on_before_any_peer_is_loaded(self):
        """A server killed part way through the start leaves no unmarked peers."""
        python(
            f"""
from lib.process import write_secret

key, _ = wireguard.generate_server_keys(cfg.pki_dir)
conf = wireguard.render_server_config(
    key, "10.8.3.0/24", 51820, 1420, [(None, "{KEY_A}", "10.8.3.2")]
)
# An operator's own PreUp, which records what wg0 holds when it runs.
seen = "PreUp = (cat /sys/class/net/%i/ifalias; wg show %i peers) > /tmp/seen"
write_secret(cfg.wg_conf, conf.replace("[Peer]", seen + chr(10) + "[Peer]", 1))
wireguard.start_wireguard(cfg)
""",
            WIREGUARD,
        )

        assert shell(NET, "cat /tmp/seen").stdout == "culvert\n"
        assert shell(NET, "wg show wg0 peers").stdout == f"{KEY_A}\n"
        assert shell(NET, "cat /sys/class/net/wg0/ifalias").stdout == "culvert\n"


class TestSharedIdentity:
    """A changed peers file reaches the running interface, a bad one does not."""

    def test_no_interface_means_nothing_to_sync(self):
        got = _result(
            """
conf = cfg.wg_conf
conf.write_text("[Interface]\\n")
print(json.dumps({
    "synced": wireguard.sync_running_interface(conf),
    "left": [p.name for p in conf.parent.glob("*.syncconf")],
}))
""",
            WIREGUARD,
        )

        assert got == {"synced": False, "left": []}

    def test_a_removed_peer_leaves_the_interface(self):
        got = _result(
            SHARED_START
            + f"""
before = held()
publish(block("bob", "{KEY_B}", 3))
wg_shared.refresh_peers(cfg, live)
print(json.dumps({{
    "before": before,
    "after": held(),
    "conf": "{KEY_A}" in cfg.wg_conf.read_text(),
    "names": wg_shared.cached_peer_names(cfg),
    "left": [p.name for p in cfg.wg_conf.parent.glob("*.syncconf")],
}}))
""",
            SHARED,
        )

        assert got == {
            "before": [KEY_A],
            "after": [KEY_B],
            "conf": False,
            "names": {KEY_B: "bob"},
            "left": [],
        }

    def test_every_instance_on_one_pki_dir_applies_a_change(self):
        """The first instance to apply a file must not hide it from the second."""
        got = _result(
            SHARED_START
            + f"""
second = Config.from_settings()
second.wg_conf = cfg.wg_conf.with_name("second.conf")
second_live = wg_shared.setup_shared_wireguard(second)
publish(block("bob", "{KEY_B}", 3))
wg_shared.refresh_peers(cfg, live)
# wg0 now stands for the second server's interface, still on the old list.
wireguard.sync_running_interface(second.wg_conf)
old = held()
wg_shared.refresh_peers(second, second_live)
print(json.dumps({{"old": old, "after": held()}}))
""",
            SHARED,
        )

        assert got == {"old": [KEY_A], "after": [KEY_B]}

    @pytest.mark.parametrize(
        ("change", "fails"),
        [
            pytest.param("", False, id="unchanged"),
            pytest.param("(source / 'peers').unlink()", True, id="gone"),
            pytest.param("publish('PostUp = x')", True, id="bad"),
            pytest.param("publish('')", True, id="empty"),
            pytest.param("publish(' \\n\\n')", True, id="blank"),
        ],
    )
    def test_the_interface_is_left_alone(self, change, fails):
        """A peer added by hand stays, so no sync ran."""
        got = _result(
            SHARED_START
            + f"""
mark()
{change}
failures = [wg_shared.refresh_peers(cfg, live) for _ in range(2)]
print(json.dumps({{
    "after": held(),
    "names": wg_shared.cached_peer_names(cfg),
    "failed": [failure is not None for failure in failures],
}}))
""",
            SHARED,
        )

        assert got == {
            "after": sorted([KEY_A, KEY_C]),
            "names": {KEY_A: "alice"},
            "failed": [fails, fails],
        }

    @pytest.mark.parametrize(
        "then",
        [
            pytest.param("", id="same-file"),
            pytest.param("publish('PostUp = x')", id="bad-file"),
            pytest.param("(source / 'peers').unlink()", id="no-file"),
        ],
    )
    def test_a_refused_sync_is_tried_again(self, then):
        """A removed peer goes at the next read, whatever that read finds."""
        got = _result(
            SHARED_START
            + f"""
subprocess.run("{HOLD_PORT}", shell=True, check=True)
publish(block("bob", "{KEY_B}", 3))
cfg.wg_port = {BUSY_PORT}
try:
    wg_shared.refresh_peers(cfg, live)
    refused = ""
except wireguard.WireGuardSyncError as exc:
    refused = str(exc)
kept = held()
subprocess.run(["ip", "link", "del", "wg9"], check=True)
{then}
wg_shared.refresh_peers(cfg, live)
print(json.dumps({{"refused": refused, "kept": kept, "after": held()}}))
""",
            SHARED,
        )

        assert "wg0 refused the new peer list" in got["refused"]
        assert (got["kept"], got["after"]) == ([KEY_A], [KEY_B])


@pytest.fixture
def server(kernel):
    """A running WireGuard server with its own PKI and nobody issued."""
    python("wireguard.setup_wireguard(cfg)\nwireguard.start_wireguard(cfg)", WIREGUARD)


def _issue(name: str, *extra: str, env: dict[str, str] = WIREGUARD, check: bool = True):
    command = f"generate-client --protocol wireguard --name {name}"
    return shell(NET, " ".join([command, *extra]), env=env, check=check)


def _revoke(name: str, check: bool = True):
    command = f"revoke-client --protocol wireguard {name}"
    return shell(NET, command, env=WIREGUARD, check=check)


def _public_key(name: str) -> str:
    return shell(NET, f"cat /etc/vpn/pki/wireguard/peers/{name}.pub").stdout.strip()


@pytest.mark.usefixtures("server")
class TestIssueAndRevoke:
    """generate-client and revoke-client against the server's own wg0."""

    def test_issue_puts_the_peer_on_the_interface_and_revoke_takes_it_off(self):
        _issue("alice")
        _issue("bob")
        alice, bob = _public_key("alice"), _public_key("bob")
        assert {alice, bob} <= set(_peers())

        _revoke("alice")

        assert bob in _peers()
        assert alice not in _peers()
        conf = shell(NET, "cat /etc/vpn/server/wg0.conf").stdout
        assert bob in conf and alice not in conf
        left = shell(NET, "find /etc/vpn/pki /etc/vpn/clients -name 'alice*'").stdout
        assert left == ""
        assert shell(NET, "find /etc/vpn/pki -name wg0.conf").stdout == ""

    def test_revoke_without_an_interface_still_revokes(self):
        _issue("alice")
        alice = _public_key("alice")
        shell(NET, "ip link del wg0")

        _revoke("alice")

        assert alice not in shell(NET, "cat /etc/vpn/server/wg0.conf").stdout

    def test_a_refused_removal_is_not_a_revocation(self):
        _issue("alice")
        live = _peers()
        shell(NET, "echo not-a-key > /etc/vpn/pki/wireguard/peers/alice.pub")
        before = _state()

        refused = _revoke("alice", check=False)

        assert refused.returncode != 0
        assert "still live" in refused.stdout + refused.stderr
        assert _state() == before
        assert _peers() == live

    @pytest.mark.parametrize(
        ("name", "extra"),
        [
            pytest.param("alice", ["--rotate"], id="rotate"),
            pytest.param("bob", [], id="new-client"),
        ],
    )
    def test_a_refused_sync_leaves_nothing_issued(self, name, extra):
        """Success here would leave the kernel on the key the operator retired."""
        _issue("alice")
        live = _peers()
        before = _state()
        shell(NET, HOLD_PORT)

        busy = {**WIREGUARD, "CULVERT_WG_PORT": str(BUSY_PORT)}
        refused = _issue(name, *extra, env=busy, check=False)

        assert refused.returncode != 0
        assert "refused the new peer list" in refused.stdout + refused.stderr
        assert _state() == before
        assert _peers() == live
