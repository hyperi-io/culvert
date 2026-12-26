#  Project:      culvert
#  File:         test_https_tunnel.py
#  Purpose:      E2E tests for VPN over HTTPS on a network that blocks the rest
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""E2E tests for running the VPN over HTTPS.

The other connectivity modules prove each listener works on an open network.
These prove the claim that actually sells the HTTPS-tunnelled listeners: that
they still work when every plain VPN port is blocked and only a web port gets
out. The client blocks its own egress to UDP 1194, TCP 1194 and UDP 51820, so
the only route to the server is TLS on 443 (stunnel) or 4443 (wstunnel).

Each test first asserts the block is genuinely in force. Without that, a
passing result would prove nothing - the traffic could simply have taken the
plain path.
"""

import time

import pytest
from conftest import CLIENT_NAME
from helpers import (
    CLIENT_CONTAINER,
    SERVER_CONTAINER,
    SERVER_IP,
    TARGET_RESPONSE,
    assert_tunnel_mode,
    block_plain_vpn_ports,
    connect_openvpn,
    connect_openvpn_https,
    connect_wireguard_https_tunnel,
    curl_target,
    disconnect_openvpn,
    disconnect_openvpn_https,
    disconnect_wireguard_https_tunnel,
    docker_exec,
    get_openvpn_log,
    has_wireguard_module,
    tcp_port_reachable,
    tls_handshake,
    unblock_plain_vpn_ports,
    wait_for_tunnel,
)

pytestmark = pytest.mark.usefixtures("compose_stack")

# An address on the server that no route names, so only the default route reaches it.
ROUTED_IP = "203.0.113.10"
ROUTED_NAME = "vpn.routed.test"


@pytest.fixture(params=[ROUTED_IP, ROUTED_NAME], ids=["address", "name"])
def routed_server(request, compose_stack):
    """Issue a client for a server reached only through the default route."""
    name = f"routed{request.param_index}"
    gateway = docker_exec(CLIENT_CONTAINER, "ip route show default").stdout.split()[2]
    docker_exec(SERVER_CONTAINER, f"ip addr replace {ROUTED_IP}/32 dev lo")
    docker_exec(
        CLIENT_CONTAINER,
        f"cp /etc/hosts /tmp/hosts && echo '{ROUTED_IP} {ROUTED_NAME}' >> /etc/hosts",
    )
    docker_exec(CLIENT_CONTAINER, f"ip route replace default via {SERVER_IP}")
    try:
        docker_exec(
            SERVER_CONTAINER,
            f"CULVERT_EXTERNAL_ENDPOINT={request.param}"
            f" generate-client --protocol openvpn --name {name}",
        )
        yield name
    finally:
        docker_exec(CLIENT_CONTAINER, f"ip route replace default via {gateway}")
        docker_exec(CLIENT_CONTAINER, "cat /tmp/hosts > /etc/hosts")
        docker_exec(SERVER_CONTAINER, f"ip addr del {ROUTED_IP}/32 dev lo", check=False)


@pytest.fixture
def plain_ports_blocked():
    """Block the client's egress to every plain VPN listener."""
    block_plain_vpn_ports()
    try:
        yield
    finally:
        unblock_plain_vpn_ports()


@pytest.mark.e2e
class TestWebPortsSpeakTLS:
    """The listeners on the web ports must present real TLS."""

    def test_https_listener_completes_tls_handshake(self):
        """stunnel on 443 must terminate TLS, not just accept bytes."""
        report = tls_handshake(443)
        assert "CONNECTION ESTABLISHED" in report, (
            f"No TLS handshake on 443. openssl said:\n{report}"
        )
        assert "TLSv1.3" in report, f"Expected TLS 1.3 on 443, got:\n{report}"

    @pytest.mark.parametrize(
        "options",
        ["-tls1_2", "-tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256"],
        ids=["tls-1.2", "weaker-suite"],
    )
    def test_https_listener_refuses_anything_weaker(self, options):
        report = tls_handshake(443, options=options)
        assert "CONNECTION ESTABLISHED" not in report, report
        assert "alert" in report, f"Expected the listener to refuse:\n{report}"

    def test_wstunnel_listener_completes_tls_handshake(self):
        """wstunnel on 4443 must serve WSS, so TLS must terminate there too."""
        report = tls_handshake(4443)
        assert "CONNECTION ESTABLISHED" in report, (
            f"No TLS handshake on 4443. openssl said:\n{report}"
        )


@pytest.mark.e2e
class TestPlainPortsBlockIsReal:
    """Guard the guard: prove the block works before relying on it."""

    def test_web_port_open_and_plain_port_closed(self, plain_ports_blocked):
        """TCP 1194 must be unreachable while 443 stays reachable."""
        assert not tcp_port_reachable(1194), (
            "TCP 1194 is still reachable, so the egress block did not take"
            " effect and the HTTPS tests below would prove nothing"
        )
        assert tcp_port_reachable(443), (
            "TCP 443 is unreachable, so the block is too broad"
        )

    def test_plain_openvpn_cannot_connect_when_blocked(self, plain_ports_blocked):
        """The plain UDP listener must fail while blocked."""
        connect_openvpn(f"{CLIENT_NAME}-udp-split.ovpn")
        try:
            with pytest.raises(TimeoutError):
                wait_for_tunnel("tun0", timeout=20)
        finally:
            disconnect_openvpn()


@pytest.mark.e2e
class TestOpenVPNOverHTTPS:
    """OpenVPN reaches the target with only 443 open."""

    def test_connects_and_reaches_target_when_plain_blocked(self, plain_ports_blocked):
        """The whole point: a working tunnel over nothing but a web port."""
        connect_openvpn_https(
            f"{CLIENT_NAME}-https-split.ovpn",
            f"{CLIENT_NAME}-stunnel.conf",
        )
        try:
            ip = wait_for_tunnel("tun0", timeout=40)
            assert ip.startswith("10.8.2."), (
                f"Expected an IP from the HTTPS listener's 10.8.2.0/24, got {ip}"
            )

            body = curl_target()
            assert body == TARGET_RESPONSE, (
                f"Expected '{TARGET_RESPONSE}', got '{body}'."
                f" OpenVPN log:\n{get_openvpn_log()}"
            )
        finally:
            disconnect_openvpn_https()

    def test_traffic_actually_traverses_stunnel(self, plain_ports_blocked):
        """The client's stunnel must hold an established session to 443.

        Confirms the path really is client -> stunnel -> 443 rather than the
        tunnel having come up some other way.
        """
        connect_openvpn_https(
            f"{CLIENT_NAME}-https-split.ovpn",
            f"{CLIENT_NAME}-stunnel.conf",
        )
        try:
            wait_for_tunnel("tun0", timeout=40)
            result = docker_exec(
                CLIENT_CONTAINER,
                "ss -tnp state established '( dport = :443 )'",
                check=False,
            )
            assert "443" in result.stdout, (
                "No established connection to port 443 while the tunnel was up."
                f" ss said:\n{result.stdout}\n{result.stderr}"
            )
        finally:
            disconnect_openvpn_https()

    def test_full_tunnel_leaves_stunnels_own_connection_outside_it(
        self, plain_ports_blocked, routed_server
    ):
        """A full tunnel over stunnel must not route the server into itself."""
        connect_openvpn_https(
            f"{routed_server}-https-full.ovpn",
            f"{routed_server}-stunnel.conf",
        )
        try:
            deadline = time.monotonic() + 40
            while "Initialization Sequence Completed" not in get_openvpn_log():
                assert time.monotonic() < deadline, get_openvpn_log()
                time.sleep(1)

            to_server = docker_exec(CLIENT_CONTAINER, f"ip route get {ROUTED_IP}")
            assert "dev tun0" not in to_server.stdout, (
                f"the server is routed into the tunnel:\n{to_server.stdout}"
            )
            assert_tunnel_mode("tun0", "full")
            assert curl_target() == TARGET_RESPONSE, get_openvpn_log()
        finally:
            disconnect_openvpn_https()


@pytest.mark.e2e
class TestWireGuardOverHTTPS:
    """WireGuard reaches the target with only 4443 open."""

    @pytest.fixture(autouse=True)
    def _require_wireguard(self):
        if not has_wireguard_module():
            pytest.skip("WireGuard kernel module unavailable on this host")

    def test_connects_and_reaches_target_when_plain_blocked(self, plain_ports_blocked):
        """WireGuard over WebSocket/TLS with UDP 51820 blocked."""
        config_name = f"{CLIENT_NAME}/wg-https-split.conf"
        connect_wireguard_https_tunnel(config_name)
        try:
            body = curl_target()
            assert body == TARGET_RESPONSE, (
                f"Expected '{TARGET_RESPONSE}', got '{body}' with UDP 51820"
                " blocked - WireGuard over HTTPS did not carry the traffic"
            )
            # The same command and prefix, forwarding to the server's health port.
            docker_exec(
                CLIENT_CONTAINER,
                "sed -n '/^# Linux and macOS:$/{n;s/^#   //p}'"
                f" /etc/vpn/clients/{config_name} | sed -e 's/ --tls-verify-certificate//'"
                """ -e "s|udp://[^']*|tcp://127.0.0.1:18090:127.0.0.1:9090|" """
                "> /tmp/other.sh && (timeout 20 env sh /tmp/other.sh"
                " >/tmp/other.log 2>&1 &) && sleep 2",
            )
            other = docker_exec(
                CLIENT_CONTAINER,
                "curl -sf --max-time 5 http://127.0.0.1:18090/livez",
                check=False,
            )
            log = docker_exec(CLIENT_CONTAINER, "cat /tmp/other.log").stdout
            assert other.returncode != 0 and "400" in log, f"{other.stdout}\n{log}"
        finally:
            disconnect_wireguard_https_tunnel(config_name)

    @pytest.mark.parametrize(
        ("prefix", "reached"),
        [
            pytest.param("", True, id="issued-prefix"),
            pytest.param("not-the-prefix", False, id="wrong-prefix"),
        ],
    )
    def test_the_documented_command_checks_the_server_and_sends_the_prefix(
        self, plain_ports_blocked, prefix, reached
    ):
        authority = docker_exec(
            SERVER_CONTAINER, "cat /etc/vpn/oauth2-tls/e2e-ca.crt"
        ).stdout
        docker_exec(CLIENT_CONTAINER, f"cat > /tmp/e2e-ca.crt <<'PEM'\n{authority}PEM")
        config_name = f"{CLIENT_NAME}/wg-https-split.conf"
        connect_wireguard_https_tunnel(config_name, ca="/tmp/e2e-ca.crt", prefix=prefix)
        try:
            body = curl_target()
            client_log = docker_exec(
                CLIENT_CONTAINER, "cat /tmp/wstunnel.log", check=False
            ).stdout
            assert (body == TARGET_RESPONSE) is reached, f"{body!r}\n{client_log}"
        finally:
            disconnect_wireguard_https_tunnel(config_name)

    def test_full_tunnel_reaches_target_without_routing_into_itself(
        self, plain_ports_blocked, wireguard_https_full_connection
    ):
        """wstunnel's own connection must stay off the wg0 default route it carries."""
        wait_for_tunnel("wg0", timeout=15)
        assert_tunnel_mode("wg0", "full")

        body = curl_target()
        state = docker_exec(
            CLIENT_CONTAINER,
            "cat /tmp/wstunnel.log; wg show; ip rule; ip route; ss -tnp;"
            " sysctl net.ipv4.conf.all.rp_filter net.ipv4.conf.eth0.rp_filter",
            check=False,
        )
        server_log = docker_exec(
            SERVER_CONTAINER, "tail -20 /var/log/vpn/wstunnel.log", check=False
        )
        assert body == TARGET_RESPONSE, (
            f"Expected '{TARGET_RESPONSE}', got '{body}': the full tunnel over"
            f" HTTPS did not carry traffic\n{state.stdout}{state.stderr}"
            f"\nserver wstunnel:\n{server_log.stdout}"
        )
