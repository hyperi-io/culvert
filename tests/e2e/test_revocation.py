#  Project:      culvert
#  File:         test_revocation.py
#  Purpose:      E2E: a revocation from an external CA ends that client alone
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Revoke one OpenVPN client while the other clients stay connected.

Each class runs its tests in order against its own server.
"""

import os
import re
import subprocess
import time
from collections.abc import Callable, Generator
from contextlib import contextmanager

import pytest
from conftest import REVOCATION_PROJECT, compose_cmd, tidy_stack
from helpers import container_logs, docker_exec, has_wireguard_module, until
from tidy import register_teardown

PKI = f"{REVOCATION_PROJECT}-pki"
SERVER = f"{REVOCATION_PROJECT}-server"
SERVER_B = f"{REVOCATION_PROJECT}-server-b"
pytestmark = pytest.mark.e2e
NETNS = f"{REVOCATION_PROJECT}-netns"
ALICE = f"{REVOCATION_PROJECT}-alice"
BOB = f"{REVOCATION_PROJECT}-bob"
WG = f"{REVOCATION_PROJECT}-wg"
# The server's end of each tunnel.
OPENVPN_PEER = "10.8.0.1"
TCP_PEER = "10.8.1.1"
WG_PEER = "10.8.3.1"
UP = "Initialization Sequence Completed"
# Each OpenVPN listener writes its own status file and log.
UDP_STATUS, UDP_LOG = "/run/vpn/status.log", "/var/log/vpn/openvpn.log"
TCP_STATUS, TCP_LOG = "/run/vpn/status-tcp.log", "/var/log/vpn/openvpn-tcp.log"
TCP_ONLY = {
    "CULVERT_E2E_PROTOCOL": "openvpn",
    "CULVERT_E2E_UDP": "false",
    "CULVERT_E2E_TCP": "true",
    # No poll either, so update-crl's SIGHUP is all that ends a session.
    "CULVERT_E2E_POLL": "0",
    "CULVERT_E2E_LOG_MODE": "both",
}
# The listeners' command lines, anchored so pkill never takes its own shell.
UDP_SERVER = "^openvpn --config /etc/vpn/server/server[.]conf"
TCP_SERVER = "^openvpn --config /etc/vpn/server/server-tcp[.]conf"

EASYRSA = (
    "export EASYRSA_BATCH=1 EASYRSA_PKI=/root/ca EASYRSA_ALGO=ec"
    " EASYRSA_CURVE=secp384r1 EASYRSA_DIGEST=sha384; /usr/share/easy-rsa/easyrsa"
)
# Written beside the live file and renamed over it, as a Secret mount updates.
PUBLISH_CRL = (
    f"{EASYRSA} gen-crl && cp /root/ca/crl.pem /shared/.crl && chmod 644 /shared/.crl"
    " && mv /shared/.crl /shared/crl.pem"
)


def _until(condition: Callable[[], bool], what: str, seconds: int = 60) -> None:
    until(condition, what, seconds, context=_server_log)


def _server_log() -> str:
    return container_logs(SERVER, tail=40)


def _client_log(client: str) -> str:
    return docker_exec(client, "cat /tmp/openvpn.log", check=False).stdout


def _ping(client: str, peer: str) -> bool:
    return docker_exec(client, f"ping -c 1 -W 2 {peer}", check=False).returncode == 0


def _session_rows(status: str = UDP_STATUS) -> list[list[str]]:
    """The server's row for each session, from a status file it wrote since."""
    written = f"grep ^TIME {status}"
    stale = docker_exec(SERVER, written).stdout
    _until(
        lambda: docker_exec(SERVER, written).stdout != stale,
        "a fresh status file",
        seconds=30,
    )
    rows = docker_exec(SERVER, f"grep ^CLIENT_LIST {status}", check=False)
    return [row.split("\t") for row in rows.stdout.splitlines()]


def _sessions(status: str = UDP_STATUS) -> dict[str, list[str]]:
    """Common name to its session's row."""
    return {row[1]: row for row in _session_rows(status)}


def _connected_since(name: str, status: str = UDP_STATUS) -> str:
    return _sessions(status)[name][8]


def _only_new(since: str) -> bool:
    """Whether bob has a session, and none of them began at since."""
    began = [row[8] for row in _session_rows() if row[1] == "bob"]
    return bool(began) and since not in began


def _wg_up_since() -> str:
    """PID 1's start time and wg0's index: a restart of either changes one.

    A handshake time proves nothing, because WireGuard rekeys every two minutes.
    """
    read = "cut -d' ' -f22 /proc/1/stat && cat /sys/class/net/wg0/ifindex"
    return docker_exec(SERVER, read).stdout


class _Pinging:
    """A ping every 200 ms from each surviving client while the block runs."""

    def __init__(self, peers: dict[str, str], count: int = 150) -> None:
        self.peers = peers
        self.count = count

    def __enter__(self):
        for client, peer in self.peers.items():
            docker_exec(
                client,
                f"ping -i 0.2 -c {self.count} -W 2 {peer} > /tmp/ping.log 2>&1 &",
            )
        return self

    def __exit__(self, exc_type, *_):
        if exc_type is None:
            for client in self.peers:
                _until(
                    lambda c=client: "packets transmitted" in self._read(c),
                    f"{client} finishes pinging",
                )

    @staticmethod
    def _read(client: str) -> str:
        return docker_exec(client, "cat /tmp/ping.log").stdout

    def lost(self) -> dict[str, int]:
        answered = {}
        for client in self.peers:
            found = re.search(r"(\d+) received", self._read(client))
            assert found, self._read(client)
            answered[client] = self.count - int(found.group(1))
        return answered


SURVIVORS = {BOB: OPENVPN_PEER, WG: WG_PEER}
NOTHING_LOST = {BOB: 0, WG: 0}
# 10 s of pings, past a SIGHUP's CRL check.
SIGHUP_PINGS = 50


def _write_pki() -> None:
    """The external CA: a server, four clients, and the shared keys."""
    docker_exec(
        PKI,
        f"cd /root && {EASYRSA} init-pki && EASYRSA_REQ_CN=external-ca {EASYRSA}"
        f" build-ca nopass && {EASYRSA} build-server-full server nopass"
        f" && for n in alice bob carol; do {EASYRSA} build-client-full $n nopass"
        " || exit 1; done",
        timeout=120,
    )
    docker_exec(
        PKI,
        "cd /root && cp ca/ca.crt ca/issued/*.crt ca/private/alice.key"
        " ca/private/bob.key ca/private/server.key /shared/"
        " && openvpn --genkey tls-crypt-v2-server /shared/tc.key"
        " && for n in alice bob; do openvpn --tls-crypt-v2 /shared/tc.key"
        " --genkey tls-crypt-v2-client /shared/$n.tc || exit 1; done"
        " && umask 077 && wg genkey > /shared/wg.key"
        " && wg pubkey < /shared/wg.key > /shared/wg.pub",
    )
    docker_exec(PKI, PUBLISH_CRL)
    # The server's own directory, not empty so Docker leaves the mode as set.
    docker_exec(PKI, "touch /server-pki/.kept && chmod 700 /server-pki")


def _connect_openvpn(
    client: str, name: str, proto: str = "udp", server: str = "server"
) -> None:
    options = (
        f"--client --dev tun0 --proto {proto} --remote {server} 1194 --nobind"
        " --connect-retry 1 2 --ca /shared/ca.crt"
        f" --cert /shared/{name}.crt --key /shared/{name}.key"
        f" --tls-crypt-v2 /shared/{name}.tc --remote-cert-tls server"
        " --tls-version-min 1.3 --auth SHA384 --data-ciphers AES-256-GCM"
        ' --pull-filter ignore "dhcp-option" --verb 3'
    )
    docker_exec(client, f"openvpn {options} --log /tmp/openvpn.log --daemon")


@contextmanager
def _external_ca(*clients: str) -> Generator[None]:
    """Start the CA and the clients, and take the whole stack down afterwards."""
    tidy_stack(REVOCATION_PROJECT)
    register_teardown(
        f"compose {REVOCATION_PROJECT}", lambda: tidy_stack(REVOCATION_PROJECT)
    )
    try:
        up = compose_cmd(REVOCATION_PROJECT, "up", "--build", "-d", "pki", *clients)
        subprocess.run(up, check=True, timeout=600)
        _write_pki()
        yield
    finally:
        tidy_stack(REVOCATION_PROJECT)


def _start_server(env: dict[str, str], *services: str) -> None:
    named = services or ("server",)
    up = compose_cmd(REVOCATION_PROJECT, "up", "--build", "--wait", "-d", *named)
    subprocess.run(
        up,
        env={**os.environ, **env},
        check=True,
        timeout=420,
    )


@pytest.fixture(scope="class")
def stack():
    """Start the CA and the server, then connect all three clients."""
    with _external_ca("client-alice", "client-bob", "client-wg"):
        if not has_wireguard_module(WG):
            pytest.skip("WireGuard kernel module not available")
        docker_exec(WG, "umask 077 && wg genkey > /tmp/key")
        public = docker_exec(WG, "wg pubkey < /tmp/key").stdout.strip()
        docker_exec(
            PKI,
            f"printf '# wg\\n[Peer]\\nPublicKey = {public}\\nAllowedIPs ="
            " 10.8.3.2/32\\n' > /shared/peers.conf",
        )
        _start_server({})
        _connect_openvpn(ALICE, "alice")
        _connect_openvpn(BOB, "bob")
        server_key = docker_exec(PKI, "cat /shared/wg.pub").stdout.strip()
        docker_exec(
            WG,
            "ip link add wg0 type wireguard"
            f" && wg set wg0 private-key /tmp/key peer {server_key}"
            f" allowed-ips {WG_PEER}/32 persistent-keepalive 5 endpoint server:51820"
            " && ip addr add 10.8.3.2/24 dev wg0 && ip link set wg0 up",
        )
        for client, peer in {ALICE: OPENVPN_PEER, **SURVIVORS}.items():
            _until(lambda c=client, p=peer: _ping(c, p), f"{client} connects")
        yield


@pytest.fixture(scope="class")
def tcp_only_stack():
    """Start a server with the TCP listener alone, and connect alice and bob."""
    with _external_ca("client-alice", "client-bob"):
        _start_server(TCP_ONLY)
        for client, name in ((ALICE, "alice"), (BOB, "bob")):
            _connect_openvpn(client, name, proto="tcp")
            _until(lambda c=client: _ping(c, TCP_PEER), f"{client} connects")
        yield


@pytest.mark.usefixtures("stack")
class TestRevocationFromAnExternalCa:
    def test_a_sighup_to_the_container_leaves_every_session_up(self):
        since, wireguard = _connected_since("bob"), _wg_up_since()

        with _Pinging(SURVIVORS, SIGHUP_PINGS) as pings:
            docker_exec(SERVER, "kill -HUP 1")

        assert pings.lost() == NOTHING_LOST, _server_log()
        assert _connected_since("bob") == since
        assert _wg_up_since() == wireguard

    def test_revoking_one_client_ends_it_alone(self):
        since, wireguard = _connected_since("bob"), _wg_up_since()

        with _Pinging(SURVIVORS) as pings:
            docker_exec(PKI, f"cd /root && {EASYRSA} revoke alice && {PUBLISH_CRL}")
            _until(
                lambda: "certificate revoked: CN=alice" in _openvpn_log(),
                "alice tries again and is refused",
            )

        assert pings.lost() == NOTHING_LOST, _server_log()
        assert not _ping(ALICE, OPENVPN_PEER)
        assert _client_log(ALICE).count(UP) == 1
        sessions = _sessions()
        assert "alice" not in sessions
        assert sessions["bob"][8] == since
        assert _client_log(BOB).count(UP) == 1
        assert _wg_up_since() == wireguard

    def test_a_session_with_no_record_is_ended_and_comes_back(self):
        """What a server on its own templates, without the hook, does to everyone."""
        since, wireguard = _connected_since("bob"), _wg_up_since()
        address = _sessions()["bob"][3]
        docker_exec(SERVER, f"rm /run/culvert-serials/{address}")
        # Two CRL polls with alice still revoked: bob is left alone.
        time.sleep(5)
        assert _client_log(BOB).count(UP) == 1
        assert "Ending bob's session" not in container_logs(SERVER)

        docker_exec(PKI, f"cd /root && {EASYRSA} revoke carol && {PUBLISH_CRL}")

        _until(lambda: _client_log(BOB).count(UP) == 2, "bob reconnects", seconds=30)
        _until(lambda: _ping(BOB, OPENVPN_PEER), "bob passes traffic", seconds=15)
        # OpenVPN lists a killed session for about 5 seconds beside the new one.
        _until(lambda: _only_new(since), "bob's old session goes", seconds=30)
        assert _wg_up_since() == wireguard
        assert _ping(WG, WG_PEER)

    def test_a_killed_listener_comes_back_alone(self):
        """The other tunnels stay up, and the container does not restart."""
        wireguard = _wg_up_since()

        with _Pinging({WG: WG_PEER}) as pings:
            docker_exec(SERVER, f"pkill -KILL -f '{UDP_SERVER}'")
            _until(
                lambda: "starting it again" in container_logs(SERVER),
                "the listener is restarted",
                seconds=15,
            )

        assert pings.lost() == {WG: 0}, _server_log()
        assert _wg_up_since() == wireguard
        # The restarted listener takes a new session.
        docker_exec(BOB, "kill $(pidof openvpn)")
        _connect_openvpn(BOB, "bob")
        _until(lambda: _ping(BOB, OPENVPN_PEER), "bob connects again")

    def test_a_restart_keeps_the_revoked_client_out(self):
        refused = _openvpn_log().count("certificate revoked: CN=alice")
        joined = _client_log(BOB).count(UP)

        subprocess.run(["docker", "restart", SERVER], check=True, timeout=120)

        _until(
            lambda: _client_log(BOB).count(UP) > joined, "bob reconnects", seconds=120
        )
        _until(lambda: _ping(BOB, OPENVPN_PEER), "bob passes traffic", seconds=15)
        _until(
            lambda: _openvpn_log().count("certificate revoked: CN=alice") > refused,
            "alice is refused again",
        )
        assert _client_log(ALICE).count(UP) == 1
        assert not _ping(ALICE, OPENVPN_PEER)
        # Neither the revocation nor the stop was refused a signal.
        assert "Not allowed to signal" not in container_logs(SERVER)

    @pytest.mark.parametrize("settings_load", [True, False])
    def test_a_killed_server_keeps_no_revoked_wireguard_peer(self, settings_load):
        client = docker_exec(WG, "wg pubkey < /tmp/key").stdout.strip()
        _publish_peer(client, "10.8.3.2")
        _until(lambda: _ping(WG, WG_PEER), "wg connects")
        other = docker_exec(PKI, "wg genkey | wg pubkey").stdout.strip()

        subprocess.run(["docker", "kill", SERVER], check=True, timeout=60)
        _publish_peer(other, "10.8.3.9")
        # The namespace kept wg0, so the kernel still serves the revoked peer.
        assert _ping(WG, WG_PEER)
        if settings_load:
            subprocess.run(["docker", "start", SERVER], check=True, timeout=60)
            _until(_healthy, "the server starts again", seconds=120)
            # The interface it made carries the mark the next start looks for.
            alias = docker_exec(SERVER, "cat /sys/class/net/wg0/ifalias")
            assert alias.stdout == "culvert\n"
            assert docker_exec(SERVER, "wg show wg0 peers").stdout.split() == [other]
            assert not _ping(WG, WG_PEER)
        else:
            # A new container in the same namespace, with a word no boolean takes.
            up = compose_cmd(REVOCATION_PROJECT, "up", "--no-deps", "-d", "server")
            env = {**os.environ, "CULVERT_E2E_UDP": "maybe"}
            subprocess.run(up, env=env, check=True, timeout=120)
            _until(
                lambda: "true or false" in container_logs(SERVER),
                "the start fails on its settings",
            )
            gone = docker_exec(NETNS, "ip link show wg0", check=False)
            assert gone.returncode != 0, gone.stdout


def _publish_peer(public_key: str, address: str) -> None:
    """Make this the only WireGuard peer the external source lists."""
    docker_exec(
        PKI,
        f"printf '# peer\\n[Peer]\\nPublicKey = {public_key}\\nAllowedIPs ="
        f" {address}/32\\n' > /shared/peers.conf",
    )


def _healthy() -> bool:
    shown = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Health.Status}}", SERVER],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )
    return shown.stdout.strip() == "healthy"


@pytest.mark.usefixtures("tcp_only_stack")
class TestRevocationOnATcpOnlyServer:
    """With UDP off, the TCP listener is the only child to keep running."""

    def test_a_sighup_to_the_container_leaves_the_session_up(self):
        since = _connected_since("bob", TCP_STATUS)

        with _Pinging({BOB: TCP_PEER}, SIGHUP_PINGS) as pings:
            docker_exec(SERVER, "kill -HUP 1")

        assert pings.lost() == {BOB: 0}, _server_log()
        assert _connected_since("bob", TCP_STATUS) == since

    def test_revoking_one_client_ends_it_alone(self):
        since = _connected_since("bob", TCP_STATUS)

        with _Pinging({BOB: TCP_PEER}) as pings:
            docker_exec(PKI, f"cd /root && {EASYRSA} revoke alice && {PUBLISH_CRL}")
            docker_exec(SERVER, "update-crl")
            _until(
                lambda: "certificate revoked: CN=alice" in _openvpn_log(TCP_LOG),
                "alice tries again and is refused",
            )

        assert pings.lost() == {BOB: 0}, _server_log()
        assert not _ping(ALICE, TCP_PEER)
        assert _client_log(ALICE).count(UP) == 1
        sessions = _sessions(TCP_STATUS)
        assert "alice" not in sessions
        assert sessions["bob"][8] == since
        assert _client_log(BOB).count(UP) == 1

    # Last: the restart reconnects every client, which the tests above count.
    def test_a_killed_listener_comes_back(self):
        """With no other listener, a restart is all that brings clients back."""
        joined = _client_log(BOB).count(UP)

        docker_exec(SERVER, f"pkill -KILL -f '{TCP_SERVER}'")

        _until(
            lambda: _client_log(BOB).count(UP) > joined, "bob reconnects", seconds=90
        )
        _until(lambda: _ping(BOB, TCP_PEER), "bob passes traffic", seconds=15)
        # In both mode the listener's lines reach the container log and its file.
        assert UP in container_logs(SERVER)
        assert UP in _openvpn_log(TCP_LOG)


@pytest.fixture(scope="class")
def two_servers():
    """Two servers, each on its own copy of one external identity."""
    with _external_ca("client-alice", "client-bob"):
        docker_exec(
            PKI,
            "cd /shared && cp ca.crt server.crt server.key tc.key crl.pem /shared-b/",
        )
        _start_server({"CULVERT_E2E_PROTOCOL": "openvpn"}, "server", "server-b")
        yield


@pytest.mark.usefixtures("two_servers")
class TestTwoServersOnOneExternalIdentity:
    """No volume in common, only the CA's list and the shared tls-crypt-v2 key."""

    def test_a_revoked_client_is_refused_by_both(self):
        for client, name in ((ALICE, "alice"), (BOB, "bob")):
            _connect_openvpn(client, name, server="server-b")
            _until(lambda c=client: _ping(c, OPENVPN_PEER), f"{client} on server b")

        docker_exec(
            PKI,
            f"cd /root && {EASYRSA} revoke alice && {PUBLISH_CRL}"
            " && cp /root/ca/crl.pem /shared-b/.crl && chmod 644 /shared-b/.crl"
            " && mv /shared-b/.crl /shared-b/crl.pem",
        )

        # alice's client tries the same server again, and is refused there.
        _until(
            lambda: "certificate revoked: CN=alice" in _openvpn_log_of(SERVER_B),
            "the second server refuses alice",
        )
        assert not _ping(ALICE, OPENVPN_PEER)
        assert _ping(BOB, OPENVPN_PEER)
        assert _client_log(BOB).count(UP) == 1

        docker_exec(ALICE, "pkill openvpn; rm -f /tmp/openvpn.log", check=False)
        _until(
            lambda: docker_exec(ALICE, "pgrep openvpn", check=False).returncode != 0,
            "alice's client stops",
        )
        # The first server polls on its own, so it may not have the list yet.
        same = "cmp /etc/vpn/pki/crl.pem /shared/crl.pem"
        _until(
            lambda: docker_exec(SERVER, same, check=False).returncode == 0,
            "the first server takes the list",
        )
        refused = _openvpn_log_of(SERVER).count("certificate revoked: CN=alice")
        _connect_openvpn(ALICE, "alice")
        _until(
            lambda: (
                _openvpn_log_of(SERVER).count("certificate revoked: CN=alice") > refused
            ),
            "the first server refuses alice",
        )
        assert UP not in _client_log(ALICE)


def _openvpn_log_of(server: str, path: str = UDP_LOG) -> str:
    return docker_exec(server, f"cat {path}").stdout


def _openvpn_log(path: str = UDP_LOG) -> str:
    return _openvpn_log_of(SERVER, path)
