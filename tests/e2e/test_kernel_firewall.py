#  Project:      culvert
#  File:         test_kernel_firewall.py
#  Purpose:      The rules lib.network leaves in a real kernel, in order
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""lib.network run in culvert's image, asserted on what iptables-save holds."""

import pytest
from kernel import NET, NOADMIN, chains, python, rules, shell, watching

pytestmark = [pytest.mark.e2e, pytest.mark.usefixtures("kernel")]

ADMIN = "10.10.0.0/16"
ESTABLISHED = "-m conntrack --ctstate RELATED,ESTABLISHED"
ROUTING = {"CULVERT_ROUTING_CONTROL_ENABLED": "true"}
BOTH = {"CULVERT_PROTOCOL": "both"}
SHARED_KEY = {
    "CULVERT_PROTOCOL": "wireguard",
    "CULVERT_PKI_MODE": "external",
    "CULVERT_SECRETS_WG_SERVER_KEY_PATH": "/tmp/shared/key",
    "CULVERT_SECRETS_WG_PEERS_PATH": "/tmp/shared/peers",
}
HANDSHAKE = "-A OUTPUT -p udp -m udp --sport 51820 -m length --length 176 -j DROP"
SEED_HANDSHAKE = "iptables -I OUTPUT 1" + HANDSHAKE.removeprefix("-A OUTPUT")
NAT_RETURN = f"-A POSTROUTING -d {ADMIN} {ESTABLISHED} -j RETURN"


def _nat(subnet: str, out: str = "eth0") -> str:
    return f"-A POSTROUTING -s {subnet} -o {out} -j MASQUERADE"


def _fwd(rule: str) -> str:
    return f"-A CULVERT_FWD {rule}"


def _default_chain(verdict: str = "DROP") -> list[str]:
    return [
        _fwd(f"-i tun+ -o tun+ -j {verdict}"),
        _fwd(f"{ESTABLISHED} -j ACCEPT"),
        _fwd("-o tun+ -j DROP"),
    ]


class TestNatRules:
    """Every tunnel subnet that carries clients is masqueraded."""

    @pytest.mark.parametrize(
        ("env", "subnets"),
        [
            pytest.param({}, ["10.8.0.0/24"], id="udp"),
            pytest.param(
                {
                    **BOTH,
                    "CULVERT_HTTPS_ENABLED": "true",
                    "CULVERT_TCP_ENABLED": "true",
                    "CULVERT_TCP_NETWORK": "10.8.16.0",
                    "CULVERT_TCP_NETMASK": "255.255.240.0",
                },
                ["10.8.0.0/24", "10.8.2.0/24", "10.8.16.0/20", "10.8.3.0/24"],
                id="every-listener",
            ),
            pytest.param(
                {"CULVERT_PROTOCOL": "wireguard", "CULVERT_UDP_ENABLED": "false"},
                ["10.8.3.0/24"],
                id="wireguard",
            ),
        ],
    )
    def test_each_tunnel_subnet_is_masqueraded_and_tcp_is_clamped(self, env, subnets):
        python("network.setup_network(cfg)", env)

        assert rules("nat", "POSTROUTING") == [_nat(subnet) for subnet in subnets]
        assert rules("mangle", "FORWARD") == [
            "-A FORWARD -p tcp -m tcp --tcp-flags SYN,RST SYN"
            " -j TCPMSS --clamp-mss-to-pmtu"
        ]

    def test_an_on_link_default_route_names_its_interface(self):
        """Such a route has no via, so the interface is found by name."""
        gateway = shell(NET, "ip route show default").stdout.split()[2]
        try:
            shell(
                NET,
                "ip link add onlink0 type wireguard"
                " && ip addr add 10.99.0.2/24 dev onlink0"
                " && ip link set onlink0 up"
                " && ip route replace default dev onlink0",
            )
            python("network.setup_network(cfg)")
            assert rules("nat", "POSTROUTING") == [_nat("10.8.0.0/24", "onlink0")]
        finally:
            shell(NET, f"ip route replace default via {gateway} dev eth0")

    @pytest.mark.parametrize(
        "prepare",
        [
            pytest.param("", id="no-route"),
            pytest.param(
                "import os\nos.environ['PATH'] = '/nonexistent'\n", id="no-ip-binary"
            ),
        ],
    )
    def test_no_way_to_tell_the_interface_takes_the_fallback(self, prepare):
        gateway = shell(NET, "ip route show default").stdout.split()[2]
        try:
            shell(NET, "ip route del default")
            found = python(f"{prepare}print(network._outbound_interface('fallback0'))")
            assert found.stdout.split() == ["fallback0"]
        finally:
            shell(NET, f"ip route replace default via {gateway} dev eth0")


class TestRoutingControl:
    """CULVERT_FWD, and the FORWARD jump that puts it in the path."""

    def test_off_by_default(self):
        python("network.setup_routing_control(cfg)")

        assert "CULVERT_FWD" not in chains("filter")
        assert rules("filter", "FORWARD") == []

    @pytest.mark.parametrize(
        ("isolation", "verdict"), [("true", "DROP"), ("false", "ACCEPT")]
    )
    def test_the_chain_in_order(self, isolation, verdict):
        """Client to client is decided before conntrack, the deny comes after."""
        env = {**ROUTING, "CULVERT_CLIENT_ISOLATION": isolation}
        python("network.setup_routing_control(cfg)", env)

        assert rules("filter", "CULVERT_FWD") == _default_chain(verdict)
        assert rules("filter", "FORWARD") == ["-A FORWARD -j CULVERT_FWD"]
        assert rules("nat", "POSTROUTING") == []

    def test_admin_holes_and_the_allow_list_on_both_protocols(self):
        """A port entry opens that port alone, and the deny closes each list."""
        env = {
            **ROUTING,
            **BOTH,
            "CULVERT_DOWNSTREAM_ADMIN_CIDRS": ADMIN,
            "CULVERT_ALLOWED_DESTINATIONS": "198.19.0.0/16:8080/tcp, 10.20.0.0/24",
        }
        python("network.setup_network(cfg)\nnetwork.setup_routing_control(cfg)", env)

        port = "-p tcp -m tcp --dport 8080 -j ACCEPT"
        assert rules("filter", "CULVERT_FWD") == [
            _fwd("-i tun+ -o tun+ -j DROP"),
            _fwd("-i tun+ -o wg0 -j DROP"),
            _fwd("-i wg0 -o tun+ -j DROP"),
            _fwd("-i wg0 -o wg0 -j DROP"),
            _fwd(f"{ESTABLISHED} -j ACCEPT"),
            _fwd(f"-s {ADMIN} -o tun+ -j ACCEPT"),
            _fwd(f"-s {ADMIN} -o wg0 -j ACCEPT"),
            _fwd("-o tun+ -j DROP"),
            _fwd("-o wg0 -j DROP"),
            _fwd(f"-d 198.19.0.0/16 -i tun+ {port}"),
            _fwd(f"-d 198.19.0.0/16 -i wg0 {port}"),
            _fwd("-d 10.20.0.0/24 -i tun+ -j ACCEPT"),
            _fwd("-d 10.20.0.0/24 -i wg0 -j ACCEPT"),
            _fwd("-i tun+ -j DROP"),
            _fwd("-i wg0 -j DROP"),
        ]
        # The reply exclusion sits above the NAT rules that would rewrite it.
        assert rules("nat", "POSTROUTING") == [
            NAT_RETURN,
            _nat("10.8.0.0/24"),
            _nat("10.8.3.0/24"),
            _nat(ADMIN, "tun+"),
            _nat(ADMIN, "wg0"),
        ]

    @pytest.mark.parametrize(
        ("clients", "hidden"),
        [
            pytest.param({"CULVERT_PUSH_ROUTES": "10.20.0.0/16"}, True, id="no-route"),
            pytest.param(
                {"CULVERT_PUSH_ROUTES": f"10.20.0.0/16,{ADMIN}"}, False, id="routed"
            ),
            pytest.param(
                {"CULVERT_PUSH_ROUTES": "10.10.5.0/24"}, True, id="part-routed"
            ),
            pytest.param({"CULVERT_FULL_TUNNEL": "true"}, False, id="full-tunnel"),
        ],
    )
    def test_the_server_stands_in_for_an_admin_the_clients_have_no_route_to(
        self, clients, hidden
    ):
        env = {**ROUTING, "CULVERT_DOWNSTREAM_ADMIN_CIDRS": ADMIN, **clients}
        python("network.setup_routing_control(cfg)", env)

        stand_in = [_nat(ADMIN, "tun+")] if hidden else []
        assert rules("nat", "POSTROUTING") == [NAT_RETURN, *stand_in]

    @pytest.mark.parametrize(
        ("bad", "raised"),
        [
            pytest.param(
                {"CULVERT_DOWNSTREAM_ADMIN_CIDRS": "10.10.0.0/33"},
                "lib.network.FirewallError",
                id="kernel-refuses-a-rule",
            ),
            pytest.param(
                {"CULVERT_ALLOWED_DESTINATIONS": "10.20.0.0/16:0/tcp"},
                "ValueError",
                id="bad-destination",
            ),
        ],
    )
    def test_a_rebuild_that_fails_leaves_no_jump(self, bad, raised):
        """The last run's jump goes first, so no half-built chain is in the path."""
        python("network.setup_routing_control(cfg)", ROUTING)
        assert rules("filter", "FORWARD") == ["-A FORWARD -j CULVERT_FWD"]

        failed = python(
            "network.setup_routing_control(cfg)", {**ROUTING, **bad}, check=False
        )

        assert failed.returncode != 0
        assert raised in failed.stderr, failed.stderr
        assert rules("filter", "FORWARD") == []


class TestLinkLocalGuard:
    """169.254.0.0/16 carries a cloud instance's metadata service."""

    @pytest.mark.parametrize(
        ("env", "interfaces"),
        [
            pytest.param({}, ["tun+"], id="openvpn"),
            pytest.param(BOTH, ["tun+", "wg0"], id="both"),
        ],
    )
    def test_dropped_on_every_tunnel_in_forward_alone(self, env, interfaces):
        """It holds with routing control off, and the server keeps its own access."""
        python("network.setup_forward_guards(cfg)", env)

        assert rules("filter", "CULVERT_GUARD") == [
            f"-A CULVERT_GUARD -d 169.254.0.0/16 -i {interface} -j DROP"
            for interface in interfaces
        ]
        assert rules("filter", "FORWARD") == ["-A FORWARD -j CULVERT_GUARD"]
        assert rules("filter", "OUTPUT") == []
        assert rules("filter", "INPUT") == []

    def test_can_be_switched_off(self):
        python(
            "network.setup_forward_guards(cfg)",
            {"CULVERT_BLOCK_LINK_LOCAL": "false"},
        )

        assert "CULVERT_GUARD" not in chains("filter")
        assert rules("filter", "FORWARD") == []


class TestRebuildOrder:
    """A chain FORWARD still jumps at must never be empty or half built."""

    @pytest.mark.parametrize(
        ("function", "env", "chain"),
        [
            pytest.param("setup_routing_control", ROUTING, "CULVERT_FWD", id="routing"),
            pytest.param("setup_forward_guards", {}, "CULVERT_GUARD", id="guard"),
        ],
    )
    def test_the_jump_goes_first_and_returns_last(self, function, env, chain):
        """End state cannot show this, so the kernel's own change events do."""
        python(f"network.{function}(cfg)", env)

        with watching() as changes:
            python(f"network.{function}(cfg)", env)

        seen = [change for change in changes if chain in change]
        assert seen[0] == f"-t filter -D FORWARD -j {chain}", seen
        assert seen[-1] == f"-t filter -A FORWARD -j {chain}", seen
        assert any(change.startswith(f"-t filter -D {chain} ") for change in seen)
        assert any(change.startswith(f"-t filter -A {chain} ") for change in seen)


class TestRestart:
    """A second start in the same network namespace."""

    def test_every_rule_is_held_once_with_the_guard_first(self):
        env = {**ROUTING, **SHARED_KEY, "CULVERT_DOWNSTREAM_ADMIN_CIDRS": ADMIN}
        start = (
            "network.setup_network(cfg)\n"
            "network.setup_routing_control(cfg)\n"
            "network.setup_forward_guards(cfg)\n"
            "network.setup_handshake_guard(cfg)\n"
        )
        python(start, env)
        first = rules("filter", "CULVERT_FWD")

        python(start, env)

        assert rules("filter", "FORWARD") == [
            "-A FORWARD -j CULVERT_GUARD",
            "-A FORWARD -j CULVERT_FWD",
        ]
        assert first and rules("filter", "CULVERT_FWD") == first
        assert len(rules("filter", "CULVERT_GUARD")) == 1
        assert rules("filter", "OUTPUT") == [HANDSHAKE]
        assert rules("nat", "POSTROUTING") == [
            NAT_RETURN,
            _nat("10.8.0.0/24"),
            _nat("10.8.3.0/24"),
            _nat(ADMIN, "wg0"),
        ]
        assert len(rules("mangle", "FORWARD")) == 1

    @pytest.mark.parametrize(
        ("function", "on", "off", "chain"),
        [
            pytest.param(
                "setup_routing_control", ROUTING, {}, "CULVERT_FWD", id="routing"
            ),
            pytest.param(
                "setup_forward_guards",
                {},
                {"CULVERT_BLOCK_LINK_LOCAL": "false"},
                "CULVERT_GUARD",
                id="guard",
            ),
        ],
    )
    def test_a_control_switched_off_leaves_no_chain(self, function, on, off, chain):
        python(f"network.{function}(cfg)", on)
        assert chain in chains("filter")

        python(f"network.{function}(cfg)", off)

        assert chain not in chains("filter")
        assert rules("filter", "FORWARD") == []


class TestHandshakeGuard:
    """Servers on one key must not start a handshake of their own."""

    @pytest.mark.parametrize(
        ("env", "seeded", "left"),
        [
            pytest.param(SHARED_KEY, False, [HANDSHAKE], id="shared"),
            pytest.param({**SHARED_KEY, **BOTH}, True, [HANDSHAKE], id="shared-both"),
            pytest.param({"CULVERT_PROTOCOL": "wireguard"}, True, [], id="own-key"),
            pytest.param(BOTH, True, [], id="own-key-both"),
            pytest.param({}, True, [HANDSHAKE], id="no-wireguard"),
        ],
    )
    def test_the_rule_after_a_start(self, env, seeded, left):
        """An earlier start's rule in this namespace is removed or kept single."""
        if seeded:
            shell(NET, SEED_HANDSHAKE)

        python("network.setup_handshake_guard(cfg)", env)

        assert rules("filter", "OUTPUT") == left

    @pytest.mark.parametrize("call", ["setup", "remove"])
    def test_a_missing_rule_is_quiet(self, call):
        """iptables complains on stderr when there is no rule to delete."""
        done = python(f"network.{call}_handshake_guard(cfg)", SHARED_KEY)

        assert "Bad rule" not in done.stderr
        assert "iptables:" not in done.stderr

    @pytest.mark.parametrize(
        ("env", "left"),
        [
            pytest.param(SHARED_KEY, [], id="shared"),
            pytest.param({"CULVERT_PROTOCOL": "wireguard"}, [HANDSHAKE], id="own-key"),
        ],
    )
    def test_shutdown_takes_a_shared_key_rule_out(self, env, left):
        shell(NET, SEED_HANDSHAKE)

        stopped = python(
            "from lib.process import ProcessManager\n"
            "manager = ProcessManager()\n"
            "manager.config = cfg\n"
            "manager.shutdown()\n",
            env,
            check=False,
        )

        assert stopped.returncode == 0, stopped.stderr
        assert rules("filter", "OUTPUT") == left


class TestWithoutNetAdmin:
    """A kernel that refuses the rules stops the start."""

    @pytest.mark.parametrize(
        ("function", "env", "purpose"),
        [
            pytest.param("setup_network", {}, "NAT for", id="nat"),
            pytest.param(
                "setup_routing_control", ROUTING, "client isolation", id="routing"
            ),
            pytest.param(
                "setup_forward_guards", {}, "link-local guard", id="link-local"
            ),
            pytest.param(
                "setup_handshake_guard",
                SHARED_KEY,
                "one server per client",
                id="handshake",
            ),
        ],
    )
    def test_raises_and_puts_nothing_in_the_path(self, function, env, purpose):
        failed = python(f"network.{function}(cfg)", env, container=NOADMIN, check=False)

        assert failed.returncode != 0
        assert "lib.network.FirewallError" in failed.stderr, failed.stderr
        assert purpose in failed.stderr
        assert rules("filter", "FORWARD", container=NOADMIN) == []
        assert rules("filter", "OUTPUT", container=NOADMIN) == []
