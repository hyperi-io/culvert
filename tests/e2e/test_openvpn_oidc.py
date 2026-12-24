#  Project:      culvert
#  File:         test_openvpn_oidc.py
#  Purpose:      E2E test of OpenVPN OIDC sign-in against a running IdP
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""An OpenVPN client signs in through openvpn-auth-oauth2 against Dex.

The server runs the corporate profile, so the group gate and the login rule are
the shipped ones. curl plays the user's browser.
"""

import html
import re
import shlex
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urljoin

import pytest
from conftest import OIDC_PROJECT, tidy_stack
from helpers import disconnect_openvpn, docker_exec, wait_for_tunnel
from tidy import register_teardown

pytestmark = pytest.mark.e2e

COMPOSE_FILE = Path(__file__).parent / "docker-compose.oidc.yml"
SERVER = f"{OIDC_PROJECT}-server"
CLIENT = f"{OIDC_PROJECT}-client"
SERVER_TUNNEL_IP = "10.8.0.1"
PASSWORD = "culvert-e2e"
MEMBER = "alice"
OUTSIDER = "mallory"

BROWSER = "curl -sS -L --cacert /tls/cert.pem -c /tmp/{user}.jar -b /tmp/{user}.jar"


def _up(*services: str) -> None:
    command = ["docker", "compose", "-f", str(COMPOSE_FILE), "-p", OIDC_PROJECT]
    up = [*command, "up", "--build", "--wait", "-d", *services]
    if subprocess.run(up, timeout=420).returncode != 0:
        # The teardown removes the containers, so their logs are printed first.
        subprocess.run([*command, "logs", "--tail", "60"], timeout=60)
        # openvpn-auth-oauth2 writes to files, not to the container log.
        subprocess.run(
            ["docker", "exec", SERVER, "bash", "-c", "tail /var/log/vpn/oauth2-*"],
            timeout=60,
        )
        pytest.fail(f"compose up failed for {services}")


@pytest.fixture(scope="module")
def stack():
    """Start the IdP and server, and issue each user a certificate."""
    tidy_stack(OIDC_PROJECT)
    register_teardown(f"compose {OIDC_PROJECT}", lambda: tidy_stack(OIDC_PROJECT))
    try:
        _up("client")
        docker_exec(
            CLIENT,
            "openssl req -x509 -newkey rsa:2048 -nodes -days 2"
            " -subj /CN=vpn.example.test"
            " -addext subjectAltName=DNS:vpn.example.test"
            " -keyout /tls/key.pem -out /tls/cert.pem",
        )
        _up("dex", "server")
        for user in (MEMBER, OUTSIDER):
            docker_exec(SERVER, f"generate-client --protocol openvpn --name {user}")
        yield
    finally:
        tidy_stack(OIDC_PROJECT)


def _until[T](found: Callable[[], T | None], what: str, seconds: int = 30) -> T:
    deadline = time.monotonic() + seconds
    while not (result := found()):
        assert time.monotonic() < deadline, f"never happened: {what}\n{_logs()}"
        time.sleep(1)
    return result


def _logs() -> str:
    done = subprocess.run(
        ["docker", "logs", "--tail", "60", SERVER],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return done.stdout + done.stderr


def _sign_in_log() -> str:
    """What the UDP listener's openvpn-auth-oauth2 wrote."""
    return docker_exec(SERVER, "cat /var/log/vpn/oauth2-udp.log").stdout


def _client_log(user: str) -> str:
    return docker_exec(CLIENT, f"cat /tmp/{user}.log", check=False).stdout


def _sign_in(user: str) -> str:
    """Connect with the user's certificate, then log that user in at the IdP.

    Returns the page the callback ended on.
    """
    docker_exec(
        CLIENT,
        f"rm -f /tmp/{user}.jar && openvpn"
        f" --config /etc/vpn/clients/{user}-udp-split.ovpn"
        f" --setenv IV_SSO webauth --daemon --log /tmp/{user}.log",
    )
    start = _until(
        lambda: re.search(r"WEB_AUTH::(https://[^\s',]+)", _client_log(user)),
        "the server sends the client a sign-in URL",
    )[1]
    browser = BROWSER.format(user=user)
    page = docker_exec(
        CLIENT, f"{browser} -w '\\n%{{url_effective}}' {shlex.quote(start)}"
    ).stdout
    body, _, at = page.rpartition("\n")
    form = re.search(r'<form[^>]* action="([^"]+)"', body)
    assert form, f"the IdP showed no login form at {at}:\n{body}"
    action = urljoin(at, html.unescape(form[1]))
    return docker_exec(
        CLIENT,
        f"{browser} --data-urlencode login={user}@example.test"
        f" --data-urlencode password={PASSWORD} {shlex.quote(action)}",
    ).stdout


@pytest.fixture
def disconnect(stack):
    yield
    disconnect_openvpn(container=CLIENT)


@pytest.mark.usefixtures("disconnect")
class TestOidcSignIn:
    """The certificate admits a device, the IdP's answer admits the person."""

    def test_a_group_member_gets_a_tunnel(self):
        _sign_in(MEMBER)

        wait_for_tunnel("tun0", container=CLIENT)
        ping = f"ping -c 1 -W 5 {SERVER_TUNNEL_IP}"
        assert docker_exec(CLIENT, ping, check=False).returncode == 0

    def test_a_user_outside_the_group_is_refused(self):
        """The certificate and login are good, and the group alone differs."""
        _sign_in(OUTSIDER)

        _until(
            lambda: "AUTH_FAILED" in _client_log(OUTSIDER),
            "the server refuses the client",
        )
        address = docker_exec(CLIENT, "ip -4 addr show dev tun0", check=False)
        assert "inet " not in address.stdout
        assert "missing required group" in _sign_in_log()
