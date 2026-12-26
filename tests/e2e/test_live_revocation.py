#  Project:      culvert
#  File:         test_live_revocation.py
#  Purpose:      E2E: revoke-client ends live sessions on local PKI
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Local PKI: what revoke-client ends, over each way in.

The server runs on the deployment contract's capabilities and no others, with
the low ports privileged, in the default file log mode.
"""

import subprocess
import time
from collections.abc import Generator

import pytest
from conftest import LIVE_PROJECT, compose_cmd, tidy_stack
from helpers import (
    connect_wireguard_https_tunnel,
    docker_exec,
    until,
    wait_for_tunnel,
)
from tidy import register_teardown

pytestmark = pytest.mark.e2e

SERVER = f"{LIVE_PROJECT.removesuffix('-revocation')}-server"
UDP, HTTPS, WSTUNNEL = (
    f"{LIVE_PROJECT.removesuffix('-revocation')}-{way}"
    for way in ("udp", "https", "wstunnel")
)
CA = "/etc/vpn/oauth2-tls/e2e-ca.crt"
CRL = "/etc/vpn/pki/crl.pem"
UP = "Initialization Sequence Completed"


def _generate(name: str) -> None:
    docker_exec(SERVER, f"generate-client --name {name}", timeout=90)


def _log(container: str, path: str = "/tmp/openvpn.log") -> str:
    return docker_exec(container, f"cat {path}", check=False).stdout


def _server_log(name: str) -> str:
    return _log(SERVER, f"/var/log/vpn/{name}")


def _reaches_server(container: str, device: str) -> bool:
    """Whether the server's end of the tunnel answers a ping."""
    ping = (
        f"ip=$(ip -4 -o addr show dev {device} | awk '{{print $4}}'"
        ' | sed \'s|\\.[0-9]*/.*|.1|\'); [ -n "$ip" ] && ping -c1 -W2 "$ip"'
    )
    return docker_exec(container, ping, check=False).returncode == 0


def _dial(container: str, config: str) -> None:
    docker_exec(
        container,
        f"openvpn --config {config} --daemon --log /tmp/openvpn.log"
        " --connect-retry 1 --connect-retry-max 3",
    )


def _keep(client: str) -> None:
    """Hold a client's files where revoke-client can't delete them."""
    docker_exec(UDP, f"cp /etc/vpn/clients/{client}-udp-split.ovpn /tmp/")
    docker_exec(
        HTTPS,
        f"cp /etc/vpn/clients/{client}-https-split.ovpn"
        f" /etc/vpn/clients/{client}-stunnel.conf /tmp/",
    )


def _connect_udp(client: str) -> None:
    _dial(UDP, f"/tmp/{client}-udp-split.ovpn")


def _connect_https(client: str) -> None:
    """Dial through the issued stunnel config, its server checks and all."""
    docker_exec(
        HTTPS,
        "sed 's/^foreground.*/foreground = no\\noutput = \\/tmp\\/stunnel.log/'"
        f" /tmp/{client}-stunnel.conf > /tmp/stunnel.conf",
    )
    docker_exec(HTTPS, "stunnel /tmp/stunnel.conf")
    _dial(HTTPS, f"/tmp/{client}-https-split.ovpn")


def _stop_openvpn(*containers: str) -> None:
    for container in containers:
        docker_exec(container, "pkill openvpn; pkill stunnel; true", check=False)
        until(
            lambda c=container: docker_exec(c, "pgrep openvpn", check=False).returncode,
            f"openvpn gone in {container}",
        )
        docker_exec(container, "rm -f /tmp/openvpn.log /tmp/stunnel.log")


def _connects(container: str) -> bool:
    """Whether the client's handshake completes. A good one takes seconds."""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if UP in _log(container):
            return True
        time.sleep(1)
    return False


@pytest.fixture(scope="module")
def stack() -> Generator[None]:
    tidy_stack(LIVE_PROJECT)
    register_teardown(f"compose {LIVE_PROJECT}", lambda: tidy_stack(LIVE_PROJECT))
    try:
        up = compose_cmd(LIVE_PROJECT, "up", "--build", "--wait", "-d")
        subprocess.run(up, check=True, timeout=600)
        for name in ("alice", "bob"):
            _generate(name)
            _keep(name)
        ca = docker_exec(SERVER, f"cat {CA}").stdout
        for client in (HTTPS, WSTUNNEL):
            docker_exec(client, "cat > /tmp/ca.crt", stdin=ca)
        yield
    finally:
        tidy_stack(LIVE_PROJECT)


@pytest.mark.usefixtures("stack")
class TestLiveRevocation:
    """Run in order: each leaves the stack as the next one finds it."""

    def test_the_issued_stunnel_config_checks_the_server(self):
        """Its certificate comes from a CA the client's system doesn't trust yet."""
        _connect_https("alice")
        try:
            until(
                lambda: "CERT: " in _log(HTTPS, "/tmp/stunnel.log"),
                "stunnel to reject the server",
                context=lambda: _log(HTTPS, "/tmp/stunnel.log"),
            )
            assert UP not in _log(HTTPS)
        finally:
            _stop_openvpn(HTTPS)
        docker_exec(
            HTTPS,
            "cp /tmp/ca.crt /usr/local/share/ca-certificates/e2e.crt"
            " && update-ca-certificates",
        )

    def test_revoke_client_ends_every_live_session_and_refuses_the_next(self):
        _connect_udp("alice")
        _connect_https("alice")
        connect_wireguard_https_tunnel(
            "alice/wg-https-split.conf", ca="/tmp/ca.crt", container=WSTUNNEL
        )
        ways = ((UDP, "tun0"), (HTTPS, "tun0"), (WSTUNNEL, "wg0"))
        for container, device in ways:
            wait_for_tunnel(device, container=container)
            until(
                lambda c=container, d=device: _reaches_server(c, d),
                f"{container} carries traffic",
            )

        docker_exec(SERVER, "revoke-client alice", timeout=60)

        for container, device in ways:
            until(
                lambda c=container, d=device: not _reaches_server(c, d),
                f"the session in {container} ended",
            )
        _stop_openvpn(UDP, HTTPS)
        _connect_udp("alice")
        _connect_https("alice")
        for log in ("openvpn.log", "openvpn-https.log"):
            until(
                lambda log=log: "certificate revoked" in _server_log(log),
                f"the reconnect refused in {log}",
                context=lambda log=log: _server_log(log)[-3000:],
            )
        assert UP not in _log(UDP) + _log(HTTPS)
        docker_exec(WSTUNNEL, "wg-quick down wg0 && wg-quick up wg0")
        assert not _reaches_server(WSTUNNEL, "wg0")
        _stop_openvpn(UDP, HTTPS)

    def test_the_server_needs_no_capability_beyond_the_contract(self):
        """File logs stay writable and rotate without CHOWN."""
        # stunnel logs a failed handshake after it has dropped to nobody.
        docker_exec(
            HTTPS,
            "timeout 10 openssl s_client -connect vpn-server:443 -tls1_2 </dev/null",
            check=False,
        )
        until(
            lambda: "SSL_accept" in _server_log("stunnel.log"),
            "stunnel writing its log",
            context=lambda: docker_exec(SERVER, "ls -l /var/log/vpn").stdout,
        )
        docker_exec(SERVER, "logrotate -f -s /tmp/state /etc/logrotate.d/vpn")

    @pytest.mark.parametrize(
        ("damage", "bob_connects"),
        [
            pytest.param(f"rm {CRL}", True, id="gone"),
            pytest.param(f"echo nonsense > {CRL}", False, id="not-a-list"),
        ],
    )
    def test_openvpn_admits_no_revoked_client_without_the_live_list(
        self, damage, bob_connects
    ):
        """Gone, the last list still holds. Unreadable, no client gets in."""
        docker_exec(SERVER, f"cp {CRL} /tmp/crl.good")
        docker_exec(SERVER, damage)
        try:
            _connect_udp("alice")
            assert not _connects(UDP), _log(UDP)
            _stop_openvpn(UDP)
            _connect_udp("bob")
            assert _connects(UDP) is bob_connects, _log(UDP)
        finally:
            _stop_openvpn(UDP)
            docker_exec(SERVER, f"cp /tmp/crl.good {CRL} && chmod 644 {CRL}")
