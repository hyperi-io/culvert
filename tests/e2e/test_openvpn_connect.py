#  Project:      culvert
#  File:         test_openvpn_connect.py
#  Purpose:      E2E tests for OpenVPN connectivity (UDP, TCP, HTTPS)
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""E2E tests for OpenVPN connectivity (UDP, TCP, HTTPS)."""

import subprocess
import time

import pytest
from conftest import CLIENT_NAME, PROJECT
from helpers import (
    CLIENT_CONTAINER,
    SERVER_CONTAINER,
    TARGET_RESPONSE,
    assert_tunnel_mode,
    connect_openvpn,
    connect_openvpn_https,
    curl_target,
    disconnect_openvpn,
    disconnect_openvpn_https,
    docker_exec,
    get_openvpn_log,
    has_wireguard_module,
    until,
    wait_for_tunnel,
)
from tidy import register_teardown

# The connectivity stack is shared across this module's tests.
pytestmark = pytest.mark.usefixtures("compose_stack")


@pytest.mark.e2e
class TestNoTunnel:
    """Verify target is unreachable without VPN."""

    def test_target_unreachable_without_vpn(self):
        """Client cannot reach target on internal network directly."""
        result = curl_target(timeout=3)
        assert result is None, (
            f"Target should be unreachable without VPN, but got: {result}"
        )


@pytest.mark.e2e
class TestOpenVPNUDP:
    """OpenVPN UDP connectivity."""

    def test_connect_and_reach_target(self, openvpn_udp_connection):
        """Client connects via UDP and reaches target through tunnel."""
        ip = wait_for_tunnel("tun0", timeout=30)
        assert ip.startswith("10.8.0."), f"Expected IP in 10.8.0.0/24, got {ip}"
        assert_tunnel_mode("tun0", "split")

        body = curl_target()
        assert body == TARGET_RESPONSE, (
            f"Expected '{TARGET_RESPONSE}', got '{body}'. "
            f"OpenVPN log:\n{get_openvpn_log()}"
        )

    def test_full_tunnel_connect_and_reach_target(self, openvpn_udp_full_connection):
        """The full-tunnel config: same reachability, but via a default route.

        Split and full route by different means - a pushed prefix versus
        redirect-gateway - so a fault in one is invisible from the other. This
        pair is also what would have caught the block-outside-dns push, which
        only breaks a full tunnel.
        """
        ip = wait_for_tunnel("tun0", timeout=30)
        assert ip.startswith("10.8.0."), f"Expected IP in 10.8.0.0/24, got {ip}"
        assert_tunnel_mode("tun0", "full")

        # The tunnel carries IPv4 only, so IPv6 must be routed into it (where
        # block-ipv6 refuses it) rather than leave by the client's own uplink.
        v6 = docker_exec(CLIENT_CONTAINER, "ip -6 route get 2001:db8::1", check=False)
        assert "dev tun0" in v6.stdout, (
            "full tunnel leaves IPv6 outside the tunnel:\n"
            f"{v6.stdout}{v6.stderr}\nOpenVPN log:\n{get_openvpn_log()}"
        )

        body = curl_target()
        assert body == TARGET_RESPONSE, (
            f"Expected '{TARGET_RESPONSE}', got '{body}'. "
            f"OpenVPN log:\n{get_openvpn_log()}"
        )

    def test_target_unreachable_after_disconnect(self):
        """After connect+disconnect, target is unreachable again."""
        connect_openvpn(f"{CLIENT_NAME}-udp-split.ovpn")
        try:
            wait_for_tunnel("tun0", timeout=30)
        finally:
            disconnect_openvpn()

        result = curl_target(timeout=3)
        assert result is None, "Target should be unreachable after disconnect"


@pytest.mark.e2e
class TestLinkLocalIsBlocked:
    """A client must not reach link-local through the server.

    On a cloud instance 169.254.169.254 is the metadata service, so forwarding
    this hands a VPN client the host's instance credentials.

    Asserted on the server's DROP COUNTER, not on the client failing to connect.
    Nothing answers at that address in this stack, so a connectivity check would
    fail identically whether or not the guard existed - it would pass for the
    wrong reason. A counter that advances is proof the server saw the packets and
    dropped them.
    """

    def _drop_count(self) -> int:
        """Packets dropped by the link-local guard so far."""
        listing = docker_exec(
            SERVER_CONTAINER, "iptables -L CULVERT_GUARD -v -n -x", check=False
        )
        assert listing.returncode == 0, (
            "the CULVERT_GUARD chain does not exist, so nothing is stopping"
            f" clients reaching link-local:\n{listing.stdout}{listing.stderr}"
        )
        total = 0
        for line in listing.stdout.splitlines():
            if "169.254.0.0/16" in line and "DROP" in line:
                total += int(line.split()[0])
        return total

    def test_server_drops_client_traffic_to_link_local(self, openvpn_udp_connection):
        wait_for_tunnel("tun0", timeout=30)
        before = self._drop_count()

        # Force it down the tunnel. A split tunnel would not route it there.
        docker_exec(
            CLIENT_CONTAINER, "ip route add 169.254.169.254/32 dev tun0", check=False
        )
        route = docker_exec(
            CLIENT_CONTAINER, "ip route get 169.254.169.254", check=False
        ).stdout
        assert "dev tun0" in route, (
            "the address is not routed through the tunnel, so the server never"
            f" sees the packets and this proves nothing:\n{route}"
        )

        docker_exec(
            CLIENT_CONTAINER,
            "curl -s --max-time 4 http://169.254.169.254/",
            timeout=15,
            check=False,
        )

        after = self._drop_count()
        assert after > before, (
            "the guard's DROP counter did not move, so the server forwarded the"
            " client's link-local traffic rather than dropping it. On a cloud"
            " instance that reaches the metadata service and returns this host's"
            f" credentials. Counter {before} -> {after}"
        )


@pytest.mark.e2e
class TestOpenVPNTCP:
    """OpenVPN TCP connectivity."""

    def test_connect_and_reach_target(self, openvpn_tcp_connection):
        """Client connects via TCP and reaches target through tunnel."""
        ip = wait_for_tunnel("tun0", timeout=30)
        assert ip.startswith("10.8.1."), f"Expected IP in 10.8.1.0/24, got {ip}"

        body = curl_target()
        assert body == TARGET_RESPONSE, (
            f"Expected '{TARGET_RESPONSE}', got '{body}'. "
            f"OpenVPN log:\n{get_openvpn_log()}"
        )


@pytest.mark.e2e
class TestOpenVPNHTTPS:
    """OpenVPN HTTPS (stunnel) connectivity."""

    @pytest.fixture(autouse=True)
    def _require_stunnel_config(self):
        """Fail, not skip, if the stunnel client config is missing.

        Skipping here would let a broken config generator turn the whole HTTPS
        path green - the listener is opted in by this stack, so the config not
        being there is a defect, not an unmet precondition.
        """
        stunnel_conf = f"{CLIENT_NAME}-stunnel.conf"
        result = docker_exec(
            CLIENT_CONTAINER,
            f"test -f /etc/vpn/clients/{stunnel_conf}",
            check=False,
        )
        assert result.returncode == 0, (
            f"{stunnel_conf} was not generated, so the HTTPS listener"
            " cannot be tested. generate-client should have produced it."
        )

    def test_connect_and_reach_target(self, openvpn_https_connection):
        """Client connects via HTTPS tunnel and reaches target."""
        ip = wait_for_tunnel("tun0", timeout=30)
        assert ip.startswith("10.8.2."), f"Expected IP in 10.8.2.0/24, got {ip}"

        body = curl_target()
        assert body == TARGET_RESPONSE, (
            f"Expected '{TARGET_RESPONSE}', got '{body}'. "
            f"OpenVPN log:\n{get_openvpn_log()}"
        )


@pytest.mark.e2e
class TestControlChannelSuite:
    """Every OpenVPN listener takes AES-256 alone on the control channel."""

    @pytest.mark.parametrize(
        ("suite", "accepted"),
        [
            pytest.param("TLS_AES_256_GCM_SHA384", True, id="aes-256"),
            pytest.param("TLS_AES_128_GCM_SHA256", False, id="aes-128"),
        ],
    )
    @pytest.mark.parametrize("listener", ["udp", "tcp", "https"])
    def test_a_client_offering_one_suite(self, listener, suite, accepted):
        profile = f"{CLIENT_NAME}-{listener}-split.ovpn"
        options = f"--tls-ciphersuites {suite}"
        # The server's log, because no TLS alert reaches a UDP client.
        suffix = "" if listener == "udp" else f"-{listener}"
        read_log = f"cat /var/log/vpn/openvpn{suffix}.log"

        def refusals() -> int:
            log = docker_exec(SERVER_CONTAINER, read_log).stdout
            return log.count("no shared cipher")

        before = refusals()

        def verdict() -> str:
            if "Initialization Sequence Completed" in get_openvpn_log():
                return "connected"
            return "refused" if refusals() > before else ""

        if listener == "https":
            connect_openvpn_https(profile, f"{CLIENT_NAME}-stunnel.conf", options)
        else:
            connect_openvpn(profile, options=options)
        try:
            got = until(verdict, "a verdict", seconds=40, context=get_openvpn_log)
            assert got == ("connected" if accepted else "refused"), get_openvpn_log()
        finally:
            disconnect_openvpn_https()


@pytest.mark.e2e
class TestStartsWithoutAnAppArmorProfile:
    """A pod or privileged container meets the host's own path-attached profiles."""

    CONTAINER = f"{PROJECT}-apparmor"

    @pytest.mark.parametrize("apparmor", ["unconfined", "docker-default"])
    @pytest.mark.parametrize("protocol", ["openvpn", "wireguard"])
    def test_the_server_becomes_ready(self, protocol, apparmor):
        """The image the stack built starts and stays up."""
        if protocol == "wireguard" and not has_wireguard_module():
            pytest.skip("WireGuard kernel module not available")
        profile = ["--security-opt", "apparmor=unconfined"]

        def remove() -> None:
            command = ["docker", "rm", "-fv", self.CONTAINER]
            subprocess.run(command, capture_output=True, check=False, timeout=60)

        def inside(*command: str) -> bool:
            """Whether the command succeeds in the container within 15 seconds."""
            argv = ["docker", "exec", self.CONTAINER, *command]
            try:
                done = subprocess.run(argv, capture_output=True, timeout=15)
            except subprocess.TimeoutExpired:
                return False
            return done.returncode == 0

        register_teardown(self.CONTAINER, remove)
        remove()
        subprocess.run(
            [
                *("docker", "run", "-d", "--name", self.CONTAINER),
                *("--label", f"com.docker.compose.project={PROJECT}"),
                *("--cap-add", "NET_ADMIN", "--device", "/dev/net/tun"),
                *(profile if apparmor == "unconfined" else []),
                *("-e", f"CULVERT_PROTOCOL={protocol}"),
                *("-e", "CULVERT_SERVER_CN=vpn-server"),
                "culvert:dev",
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )
        try:
            ready = ("curl", "-sf", "--max-time", "5", "localhost:9090/readyz")
            deadline = time.monotonic() + 90
            while not inside(*ready):
                state = docker_output("inspect", "-f", "{{.State.Status}}")
                assert state == "running" and time.monotonic() < deadline, (
                    f"not ready, {state}:\n{docker_output('logs', '--tail', '15')}"
                )
                time.sleep(1)
            assert inside("/entrypoint.py", "healthcheck")
        finally:
            remove()


def docker_output(*args: str) -> str:
    """What one docker command says about the AppArmor test's container."""
    result = subprocess.run(
        ["docker", *args, TestStartsWithoutAnAppArmorProfile.CONTAINER],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30,
    )
    return (result.stdout + result.stderr).strip()
