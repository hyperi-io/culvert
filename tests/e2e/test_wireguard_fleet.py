#  Project:      culvert
#  File:         test_wireguard_fleet.py
#  Purpose:      E2E tests for two WireGuard servers sharing a key and peers file
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Two WireGuard servers on one key and one peers file, with real `wg`.

The tests run in order: a client connects, moves between the servers, and is
then removed from the peers file while the other client stays.
"""

import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import FLEET_PROJECT, tidy_stack
from helpers import docker_exec
from tidy import register_teardown

COMPOSE_FILE = Path(__file__).parent / "docker-compose.wireguard-fleet.yml"
ADMIN = f"{FLEET_PROJECT}-admin"
SERVERS = {"a": f"{FLEET_PROJECT}-server-a", "b": f"{FLEET_PROJECT}-server-b"}
SERVER_IPS = {"a": "172.30.2.10", "b": "172.30.2.11"}
CLIENTS = {
    f"{FLEET_PROJECT}-client-a": "10.8.3.2",
    f"{FLEET_PROJECT}-client-b": "10.8.3.3",
}
MOVER, STAYER = CLIENTS
TUNNEL_SERVER = "10.8.3.1"
RULE = "-p udp -m udp --sport 51820 -m length --length 176 -j DROP"


def _compose(*args: str) -> list[str]:
    command = ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", FLEET_PROJECT]
    return [*command, *args]


def _until(condition: Callable[[], bool], what: str, seconds: int = 90) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, f"never happened: {what}"
        time.sleep(1)


def _ping(client: str) -> bool:
    command = f"ping -c 1 -W 2 {TUNNEL_SERVER}"
    return docker_exec(client, command, check=False).returncode == 0


def _wg(container: str, what: str) -> dict[str, str]:
    """`wg show wg0 <what>` as public key to value."""
    shown = docker_exec(container, f"wg show wg0 {what}").stdout
    return dict(line.split("\t", 1) for line in shown.splitlines() if "\t" in line)


def _publish_peers(text: str) -> None:
    """Replace the peers file whole, as a mounted Secret does."""
    subprocess.run(
        ["docker", "exec", "-i", ADMIN, "bash", "-c"]
        + ["cat > /shared/next && mv /shared/next /shared/peers.conf"],
        input=text,
        text=True,
        encoding="utf-8",
        check=True,
        timeout=30,
    )


def _block(name: str, public_key: str, address: str) -> str:
    return f"# {name}\n[Peer]\nPublicKey = {public_key}\nAllowedIPs = {address}/32\n"


def _point_at(client: str, server_key: str, server: str) -> None:
    endpoint = f"{SERVER_IPS[server]}:51820"
    docker_exec(client, f"wg set wg0 peer {server_key} endpoint {endpoint}")


def _logs(server: str) -> str:
    done = subprocess.run(
        ["docker", "logs", SERVERS[server]],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
        timeout=30,
    )
    return done.stdout + done.stderr


@pytest.fixture(scope="module")
def fleet():
    """Write the key and peers file, start both servers and both clients."""
    tidy_stack(FLEET_PROJECT)
    register_teardown(f"compose {FLEET_PROJECT}", lambda: tidy_stack(FLEET_PROJECT))
    try:
        others = ("peers-admin", "client-a", "client-b")
        subprocess.run(
            _compose("up", "--build", "-d", *others), check=True, timeout=420
        )
        docker_exec(
            ADMIN,
            "umask 077 && wg genkey > /shared/server.key"
            " && wg pubkey < /shared/server.key > /shared/server.pub"
            " && touch /shared/unused",
        )
        server_key = docker_exec(ADMIN, "cat /shared/server.pub").stdout.strip()
        keys = {}
        for client in CLIENTS:
            docker_exec(client, "umask 077 && wg genkey > /tmp/key")
            keys[client] = docker_exec(client, "wg pubkey < /tmp/key").stdout.strip()
        blocks = {
            client: _block(client, keys[client], address)
            for client, address in CLIENTS.items()
        }
        _publish_peers("\n".join(blocks.values()))
        subprocess.run(
            _compose("up", "--build", "--wait", "-d", "server-a", "server-b"),
            check=True,
            timeout=420,
        )
        for client, address in CLIENTS.items():
            docker_exec(
                client,
                "ip link add wg0 type wireguard"
                f" && wg set wg0 private-key /tmp/key peer {server_key}"
                f" allowed-ips {TUNNEL_SERVER}/32 persistent-keepalive 5"
                f" endpoint {SERVER_IPS['a']}:51820"
                f" && ip addr add {address}/24 dev wg0 && ip link set wg0 up",
            )
        yield {"server": server_key, "clients": keys, "blocks": blocks}
    finally:
        tidy_stack(FLEET_PROJECT)


@pytest.mark.e2e
class TestWireGuardFleet:
    """One identity on two servers."""

    def test_both_servers_serve_the_shared_identity(self, fleet):
        for name, container in SERVERS.items():
            public = docker_exec(container, "wg show wg0 public-key").stdout.strip()
            assert public == fleet["server"], name
            assert set(_wg(container, "allowed-ips")) == set(fleet["clients"].values())
            rules = docker_exec(container, "iptables -S OUTPUT").stdout
            assert rules.count(RULE) == 1, rules
        for client in CLIENTS:
            _until(lambda c=client: _ping(c), f"{client} connects to server a")

    def test_a_sighup_to_the_container_leaves_the_server_running(self, fleet):
        """A WireGuard-only entrypoint has no listener process to wait on."""
        docker_exec(SERVERS["a"], "kill -HUP 1")
        time.sleep(2)

        for client in CLIENTS:
            assert _ping(client), _logs("a")

    def test_no_server_issues_or_revokes_a_wireguard_client(self, fleet):
        commands = ("generate-client --protocol wireguard --name x", "revoke-client x")
        for command in commands:
            done = docker_exec(SERVERS["a"], command, check=False)
            assert done.returncode == 1, done.stdout + done.stderr
            assert "peers file" in done.stdout + done.stderr

    def test_a_client_moves_between_the_servers(self, fleet):
        key = fleet["clients"][MOVER]
        assert _wg(SERVERS["b"], "latest-handshakes")[key] == "0"
        _point_at(MOVER, fleet["server"], "b")
        # Only data makes a client with a live session start a new one, so ping first.
        _until(
            lambda: _ping(MOVER) and _wg(SERVERS["b"], "latest-handshakes")[key] != "0",
            "the client is served by server b",
        )
        assert _ping(STAYER)

    def test_a_server_never_starts_a_handshake(self, fleet):
        """A server with data for a silent client is what tries to."""
        server = SERVERS["b"]
        docker_exec(MOVER, "ip link set wg0 down")
        docker_exec(server, f"ping -c 1 -W 1 {CLIENTS[MOVER]}", check=False)

        def dropped() -> bool:
            listed = docker_exec(server, "iptables -L OUTPUT -v -x -n").stdout
            rows = [line.split() for line in listed.splitlines()]
            return any("length" in row and int(row[0]) > 0 for row in rows)

        try:
            _until(dropped, "server b tries a handshake and it is dropped")
        finally:
            docker_exec(MOVER, "ip link set wg0 up")
        _until(lambda: _ping(MOVER), "the client is back")

    def test_a_restarted_server_is_reached_again(self, fleet):
        """A one-server tunnel recovers on the client's handshake alone."""
        subprocess.run(
            ["docker", "restart", SERVERS["b"]],
            capture_output=True,
            check=True,
            timeout=90,
        )
        _until(lambda: _ping(MOVER), "the client reconnects to the restarted server")

    def test_a_bad_peers_file_keeps_the_last_list(self, fleet):
        _publish_peers(fleet["blocks"][STAYER] + "PostUp = touch /tmp/owned\n")
        for name, container in SERVERS.items():
            _until(
                lambda n=name: "peers file rejected" in _logs(n),
                f"server {name} refuses the file",
            )
            assert set(_wg(container, "allowed-ips")) == set(fleet["clients"].values())
        assert _ping(MOVER)

    def test_a_removed_peer_is_locked_out_of_both(self, fleet):
        key = fleet["clients"][MOVER]
        assert _ping(MOVER), "the session being revoked has to be live first"
        _publish_peers(fleet["blocks"][STAYER])
        for name, container in SERVERS.items():
            _until(
                lambda c=container: key not in _wg(c, "allowed-ips"),
                f"server {name} drops the peer",
            )
        # The client still holds its session keys, and the server has none.
        assert not _ping(MOVER)
        for name in SERVERS:
            docker_exec(
                MOVER,
                f"wg set wg0 peer {fleet['server']} remove && wg set wg0 peer"
                f" {fleet['server']} allowed-ips {TUNNEL_SERVER}/32"
                f" persistent-keepalive 1 endpoint {SERVER_IPS[name]}:51820",
            )
            assert not _ping(MOVER), f"server {name} let the removed client back"
            handshakes = _wg(MOVER, "latest-handshakes")
            assert handshakes[fleet["server"]] == "0", name
        assert _ping(STAYER)
