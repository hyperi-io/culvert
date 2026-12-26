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
import os
import re
import shlex
import subprocess
import time
from urllib.parse import urljoin

import pytest
from conftest import OIDC_PROJECT, compose_cmd, tidy_stack
from helpers import (
    connect_openvpn,
    container_logs,
    disconnect_openvpn,
    docker_exec,
    until,
    wait_for_tunnel,
)
from tidy import register_teardown

pytestmark = pytest.mark.e2e

SERVER = f"{OIDC_PROJECT}-server"
CLIENT = f"{OIDC_PROJECT}-client"
SERVER_TUNNEL_IP = "10.8.0.1"
TCP_TUNNEL_IP = "10.8.1.1"
PASSWORD = "culvert-e2e"
MEMBER = "alice"
OUTSIDER = "mallory"
# A certificate whose name no IdP user has.
OTHER_CERT = "bob"

BROWSER = "curl -sS -L --cacert /tls/cert.pem -c /tmp/{user}.jar -b /tmp/{user}.jar"


def _up(*services: str, local: str = os.devnull) -> None:
    """Start services, with `local` laid over the server's corporate profile."""
    up = compose_cmd(OIDC_PROJECT, "up", "--build", "--wait", "-d", *services)
    env = {**os.environ, "CULVERT_E2E_CORPORATE_LOCAL": local}
    if subprocess.run(up, timeout=420, env=env).returncode != 0:
        # The teardown removes the containers, so their logs are printed first.
        subprocess.run(compose_cmd(OIDC_PROJECT, "logs", "--tail", "60"), timeout=60)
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
        for name in (MEMBER, OUTSIDER, OTHER_CERT):
            docker_exec(SERVER, f"generate-client --protocol openvpn --name {name}")
        yield
    finally:
        tidy_stack(OIDC_PROJECT)


def _server_tail() -> str:
    return container_logs(SERVER, tail=60)


def _sign_in_log() -> str:
    """What the UDP listener's openvpn-auth-oauth2 wrote."""
    return docker_exec(SERVER, "cat /var/log/vpn/oauth2-udp.log").stdout


def _client_log(user: str) -> str:
    return docker_exec(CLIENT, f"cat /tmp/{user}.log", check=False).stdout


def _sign_in(user: str, cert: str = "") -> str:
    """Connect with a certificate, the user's own by default, then log the user in.

    Returns the page the callback ended on.
    """
    cert = cert or user
    docker_exec(
        CLIENT,
        f"rm -f /tmp/{user}.jar && openvpn"
        f" --config /etc/vpn/clients/{cert}-udp-split.ovpn"
        f" --setenv IV_SSO webauth --daemon --log /tmp/{cert}.log",
    )
    start = until(
        lambda: re.search(r"WEB_AUTH::(https://[^\s',]+)", _client_log(cert)),
        "the server sends the client a sign-in URL",
        seconds=30,
        context=_server_tail,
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


def _assert_tunnel() -> None:
    wait_for_tunnel("tun0", container=CLIENT)
    ping = f"ping -c 1 -W 5 {SERVER_TUNNEL_IP}"
    assert docker_exec(CLIENT, ping, check=False).returncode == 0


def _assert_refused(cert: str) -> None:
    until(
        lambda: "AUTH_FAILED" in _client_log(cert),
        "the server refuses the client",
        seconds=30,
        context=_server_tail,
    )
    address = docker_exec(CLIENT, "ip -4 addr show dev tun0", check=False)
    assert "inet " not in address.stdout


@pytest.fixture
def disconnect(stack):
    yield
    disconnect_openvpn(container=CLIENT)


@pytest.fixture
def gate_off(stack, tmp_path):
    """Recreate the server with one gate emptied beside the corporate profile."""

    def turn_off(key: str) -> None:
        local = tmp_path / "corporate.local.yaml"
        local.write_text(f'{key}: ""\n', encoding="utf-8")
        _up("server", local=str(local))

    yield turn_off
    _up("server")


@pytest.mark.usefixtures("disconnect")
class TestOidcSignIn:
    """The certificate admits a device, the IdP's answer admits the person."""

    def test_a_group_member_gets_a_tunnel(self):
        _sign_in(MEMBER)

        _assert_tunnel()

    def test_a_signed_in_session_is_ended_through_the_passthrough(self):
        """openvpn-auth-oauth2 holds the one management connection OpenVPN serves."""
        _sign_in(MEMBER)
        _assert_tunnel()
        certificate = f"/etc/vpn/pki/issued/{MEMBER}.crt"
        shown = docker_exec(SERVER, f"openssl x509 -in {certificate} -noout -serial")
        serial = shown.stdout.strip().partition("=")[2]

        def end(revoked: str) -> str:
            script = (
                "from lib.management import end_revoked_sessions;"
                f" end_revoked_sessions('udp', {{0x{revoked}}})"
            )
            done = docker_exec(SERVER, f'python3 -c "{script}"')
            return done.stdout + done.stderr

        # The session's serial is on record, so revoking another leaves it up.
        assert "Ending" not in end("1")
        assert "certificate revoked: SUCCESS" in end(serial)

    def test_a_user_outside_the_group_is_refused(self):
        """The certificate and login are good, and the group alone differs."""
        _sign_in(OUTSIDER)

        _assert_refused(OUTSIDER)
        assert "missing required group" in _sign_in_log()
        assert "gate is off" not in container_logs(SERVER)

    def test_a_member_on_another_certificate_is_refused(self):
        """The group is good, and the certificate belongs to someone else."""
        _sign_in(MEMBER, cert=OTHER_CERT)

        _assert_refused(OTHER_CERT)

    def test_a_restarted_listener_still_signs_users_in(self):
        """The sign-in helper has to reach the new management socket."""
        listener = "^openvpn --config /etc/vpn/server/server[.]conf"
        docker_exec(SERVER, f"pkill -KILL -f '{listener}'")
        until(
            lambda: "starting it again" in container_logs(SERVER),
            "the listener is restarted",
            seconds=15,
            context=_server_tail,
        )

        _sign_in(MEMBER)

        _assert_tunnel()

    def test_with_the_group_gate_off_an_outsider_gets_a_tunnel(self, gate_off):
        gate_off("oauth2_validate_groups")
        assert "OIDC group gate is off" in container_logs(SERVER)

        _sign_in(OUTSIDER)

        _assert_tunnel()

    def test_with_the_login_rule_off_another_certificate_connects(self, gate_off):
        gate_off("oauth2_validate_expression")
        assert "OIDC login rule is off" in container_logs(SERVER)

        _sign_in(MEMBER, cert=OTHER_CERT)

        _assert_tunnel()


def _server_started_at() -> str:
    shown = ["docker", "inspect", "-f", "{{.State.StartedAt}} {{.State.Running}}"]
    done = subprocess.run(
        [*shown, SERVER], capture_output=True, encoding="utf-8", check=True, timeout=30
    )
    return done.stdout.strip()


@pytest.fixture
def no_idp(stack, tmp_path):
    """Start the server with its IdP down and a certificate-only TCP listener."""
    local = tmp_path / "corporate.local.yaml"
    local.write_text("oauth2_tcp_enabled: false\n", encoding="utf-8")
    subprocess.run(compose_cmd(OIDC_PROJECT, "stop", "dex"), check=True, timeout=120)
    _up("--no-deps", "--force-recreate", "server", local=str(local))
    yield
    disconnect_openvpn(container=CLIENT)
    _up("dex", "server")


class TestUnreachableIdp:
    """An IdP outage takes OIDC sign-in down, and nothing else."""

    def test_the_server_outlasts_it_and_sign_in_returns(self, no_idp):
        # The seventh death is past the six that end a server for any other child.
        until(
            lambda: container_logs(SERVER).count("oauth2-udp is down") > 6,
            "the sign-in helper is still being restarted",
            seconds=150,
            context=_server_tail,
        )
        started = _server_started_at()
        assert started.endswith("true")
        docker_exec(SERVER, "curl -sf http://localhost:9090/livez")
        docker_exec(SERVER, "curl -sf http://localhost:9090/readyz")

        # Sign-in fails closed: TLS completes, and no tunnel or sign-in URL follows.
        docker_exec(
            CLIENT,
            f"openvpn --config /etc/vpn/clients/{MEMBER}-udp-split.ovpn"
            f" --setenv IV_SSO webauth --daemon --log /tmp/{MEMBER}.log",
        )
        until(
            lambda: "Peer Connection Initiated" in _client_log(MEMBER),
            "the client completes the TLS handshake",
            seconds=30,
            context=_server_tail,
        )
        time.sleep(10)
        assert "WEB_AUTH" not in _client_log(MEMBER)
        address = docker_exec(CLIENT, "ip -4 addr show dev tun0", check=False)
        assert "inet " not in address.stdout
        disconnect_openvpn(container=CLIENT)

        connect_openvpn(f"{MEMBER}-tcp-split.ovpn", container=CLIENT)
        wait_for_tunnel("tun0", container=CLIENT)
        ping = f"ping -c 1 -W 5 {TCP_TUNNEL_IP}"
        assert docker_exec(CLIENT, ping, check=False).returncode == 0
        disconnect_openvpn(container=CLIENT)

        _up("--no-deps", "dex")
        listening = "exec 3<>/dev/tcp/127.0.0.1/9000"
        until(
            lambda: docker_exec(SERVER, listening, check=False).returncode == 0,
            "the sign-in helper listens",
            context=_server_tail,
        )
        _sign_in(MEMBER)

        _assert_tunnel()
        assert _server_started_at() == started
