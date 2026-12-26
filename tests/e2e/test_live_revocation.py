#  Project:      culvert
#  File:         test_live_revocation.py
#  Purpose:      E2E: revoke-client ends live sessions on local PKI
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Local PKI: what revoke-client ends, over each way in.

The server runs on the deployment contract's capabilities and no others, with
the low ports privileged, in the default file log mode. It looks at no CRL on
its own, so a session it loses was ended by the command.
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
UDP, HTTPS, WSTUNNEL, BOB = (
    f"{LIVE_PROJECT.removesuffix('-revocation')}-{way}"
    for way in ("udp", "https", "wstunnel", "bob")
)
CA = "/etc/vpn/oauth2-tls/e2e-ca.crt"
CRL = "/etc/vpn/pki/crl.pem"
UP = "Initialization Sequence Completed"
REVOKED = "certificate revoked"


def _generate(name: str) -> None:
    docker_exec(SERVER, f"generate-client --name {name}", timeout=90)


def _log(container: str, path: str = "/tmp/openvpn.log") -> str:
    return docker_exec(container, f"cat {path}", check=False).stdout


def _server_log(name: str) -> str:
    return _log(SERVER, f"/var/log/vpn/{name}")


def _answers(container: str, device: str, pings: int = 1) -> bool:
    """Whether the server's end of the tunnel answers any of the pings."""
    ping = (
        f"ip=$(ip -4 -o addr show dev {device} | awk '{{print $4}}'"
        " | sed 's|\\.[0-9]*/.*|.1|'); [ -n \"$ip\" ] && "
        f'ping -c{pings} -W2 "$ip"'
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


def _running(container: str, name: str) -> bool:
    return docker_exec(container, f"pgrep {name}", check=False).returncode == 0


def _stop(*containers: str) -> None:
    """Stop each client's daemons, and wait for their ports to be free."""
    for container in containers:
        docker_exec(container, "pkill openvpn; pkill stunnel; true", check=False)
        for name in ("openvpn", "stunnel"):
            until(
                lambda c=container, n=name: not _running(c, n),
                f"{name} gone in {container}",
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
        for name in ("alice", "bob", "carol"):
            _generate(name)
        for name in ("alice", "carol"):
            _keep(name)
        yield
    finally:
        tidy_stack(LIVE_PROJECT)


@pytest.fixture
def trusted(stack) -> None:
    """Both TLS clients trust the CA of the server's certificate."""
    ca = docker_exec(SERVER, f"cat {CA}").stdout
    for client in (HTTPS, WSTUNNEL):
        docker_exec(client, "cat > /tmp/ca.crt", stdin=ca)
    docker_exec(
        HTTPS,
        "cp /tmp/ca.crt /usr/local/share/ca-certificates/e2e.crt"
        " && update-ca-certificates",
    )


@pytest.fixture(scope="module")
def carol_revoked(stack) -> None:
    """A client revoked before the live list is damaged."""
    docker_exec(SERVER, "revoke-client carol", timeout=60)


@pytest.mark.usefixtures("stack")
class TestLiveRevocation:
    def test_the_issued_stunnel_config_checks_the_server(self):
        """Its certificate comes from a CA the client's system doesn't trust yet."""
        # The trust an earlier test may have installed.
        docker_exec(
            HTTPS,
            "rm -f /usr/local/share/ca-certificates/e2e.crt && update-ca-certificates",
        )
        _connect_https("alice")
        try:
            until(
                lambda: "CERT: " in _log(HTTPS, "/tmp/stunnel.log"),
                "stunnel to reject the server",
                context=lambda: _log(HTTPS, "/tmp/stunnel.log"),
            )
            assert UP not in _log(HTTPS)
        finally:
            _stop(HTTPS)

    @pytest.mark.usefixtures("trusted")
    def test_revoke_client_ends_every_live_session_and_refuses_the_next(self):
        ways = ((UDP, "tun0"), (HTTPS, "tun0"), (WSTUNNEL, "wg0"))
        try:
            _connect_udp("alice")
            _connect_https("alice")
            connect_wireguard_https_tunnel(
                "alice/wg-https-split.conf", ca="/tmp/ca.crt", container=WSTUNNEL
            )
            _dial(BOB, "/etc/vpn/clients/bob-udp-split.ovpn")
            for container, device in (*ways, (BOB, "tun0")):
                wait_for_tunnel(device, container=container)
                until(
                    lambda c=container, d=device: _answers(c, d),
                    f"{container} carries traffic",
                )
            self._assert_each_session_is_on_record()

            said = docker_exec(SERVER, "revoke-client alice", timeout=60)

            # The command ended both OpenVPN sessions itself.
            for socket in ("management-udp.sock", "management-https.sock"):
                assert f"Ended live sessions on {socket}" in said.stdout + said.stderr
            for container, device in ways:
                # Every one of five pings lost, not one dropped.
                until(
                    lambda c=container, d=device: not _answers(c, d, pings=5),
                    f"the session in {container} ended",
                )
            assert _answers(BOB, "tun0", pings=5)
            assert _log(BOB).count(UP) == 1, _log(BOB)

            self._assert_the_next_connection_is_refused()

            docker_exec(WSTUNNEL, "wg-quick down wg0 && wg-quick up wg0")
            assert not _answers(WSTUNNEL, "wg0", pings=5)
        finally:
            _stop(UDP, HTTPS, BOB)
            docker_exec(WSTUNNEL, "wg-quick down wg0; pkill wstunnel", check=False)

    @staticmethod
    def _assert_each_session_is_on_record() -> None:
        """record-serial names the issuing CA, as one serial can have two."""
        shown = docker_exec(
            SERVER,
            "openssl x509 -in /etc/vpn/pki/ca.crt -noout -fingerprint -sha256",
        ).stdout
        fingerprint = shown.strip().partition("=")[2].lower()
        records = docker_exec(SERVER, "cat /run/culvert-serials/*").stdout.split("\n")
        issuers = [line.split()[0] for line in records if line]
        assert len(issuers) >= 3 and set(issuers) == {fingerprint}, records

    @staticmethod
    def _assert_the_next_connection_is_refused() -> None:
        _stop(UDP, HTTPS)
        logs = ("openvpn.log", "openvpn-https.log")
        before = {log: _server_log(log).count(REVOKED) for log in logs}
        _connect_udp("alice")
        _connect_https("alice")
        for log in logs:
            until(
                lambda log=log: _server_log(log).count(REVOKED) > before[log],
                f"the reconnect refused in {log}",
                context=lambda log=log: _server_log(log)[-3000:],
            )
        assert not _connects(UDP), _log(UDP)
        assert UP not in _log(HTTPS), _log(HTTPS)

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

    @pytest.mark.usefixtures("carol_revoked")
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
        # OpenVPN reads a changed list at a handshake, so one has to see it first.
        before = _server_log("openvpn.log").count(REVOKED)
        _connect_udp("carol")
        try:
            until(
                lambda: _server_log("openvpn.log").count(REVOKED) > before,
                "the server reading the list with carol on it",
            )
        finally:
            _stop(UDP)
        docker_exec(SERVER, f"cp {CRL} /tmp/crl.good")
        docker_exec(SERVER, damage)
        try:
            _connect_udp("carol")
            assert not _connects(UDP), _log(UDP)
            _stop(UDP)
            _dial(BOB, "/etc/vpn/clients/bob-udp-split.ovpn")
            assert _connects(BOB) is bob_connects, _log(BOB)
        finally:
            _stop(UDP, BOB)
            docker_exec(SERVER, f"cp /tmp/crl.good {CRL} && chmod 644 {CRL}")
