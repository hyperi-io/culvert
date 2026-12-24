#  Project:      culvert
#  File:         test_network.py
#  Purpose:      Tests for the pure functions of the network module
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""The pure parts of lib.network. The rules it installs: tests/e2e."""

import pytest
from lib.config import Config
from lib.network import (
    Destination,
    _csv_cidrs,
    _prefixlen,
    _vpn_interfaces,
    parse_destination,
)


@pytest.mark.parametrize(
    ("netmask", "prefix"),
    [("255.255.255.0", 24), ("255.255.0.0", 16), ("255.255.240.0", 20)],
)
def test_prefixlen_follows_the_netmask(netmask, prefix):
    """Netmask -> prefix length derivation used by the NAT rules."""
    assert _prefixlen("10.8.0.0", netmask) == prefix


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ("10.20.0.0/16", Destination("10.20.0.0/16")),
        (" 10.20.0.0/16 ", Destination("10.20.0.0/16")),
        ("10.20.5.0/16", Destination("10.20.0.0/16")),
        ("10.20.0.7", Destination("10.20.0.7/32")),
        ("198.19.0.0/16:8080/tcp", Destination("198.19.0.0/16", 8080, "tcp")),
        ("198.19.0.10:53/udp", Destination("198.19.0.10/32", 53, "udp")),
        ("10.0.0.0/8:65535/tcp", Destination("10.0.0.0/8", 65535, "tcp")),
    ],
)
def test_destination_forms_that_parse(entry, expected):
    """A bare CIDR means every port, and CIDR:PORT/PROTO narrows it to one."""
    assert parse_destination(entry) == expected


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        ("10.20.0.0/16:8080", "CIDR:PORT/PROTO"),
        ("10.20.0.0/16:8080/sctp", "CIDR:PORT/PROTO"),
        ("10.20.0.0/16:/tcp", "CIDR:PORT/PROTO"),
        ("10.20.0.0/16:0/tcp", "outside 1-65535"),
        ("10.20.0.0/16:65536/tcp", "outside 1-65535"),
        ("not-a-cidr", "IPv4 CIDR"),
        ("10.20.0.0/33", "IPv4 CIDR"),
        ("10.20.0.0/16; id", "CIDR:PORT/PROTO"),
        ("10.20.0.0/16:8080/tcp -j ACCEPT", "CIDR:PORT/PROTO"),
        ("fd00::/8", "CIDR:PORT/PROTO"),
    ],
)
def test_destination_forms_that_are_refused(entry, reason):
    """A port needs its protocol, and nothing else rides along into iptables."""
    with pytest.raises(ValueError, match=reason):
        parse_destination(entry)


@pytest.mark.parametrize(
    ("raw", "cidrs"),
    [
        pytest.param("", [], id="empty"),
        pytest.param(
            " 10.0.0.0/8 ,, 172.16.0.0/12 ",
            ["10.0.0.0/8", "172.16.0.0/12"],
            id="spaces-and-blanks",
        ),
    ],
)
def test_csv_cidrs(raw, cidrs):
    assert _csv_cidrs(raw) == cidrs


@pytest.mark.parametrize(
    ("protocol", "interfaces"),
    [("openvpn", ["tun+"]), ("wireguard", ["wg0"]), ("both", ["tun+", "wg0"])],
)
def test_vpn_interfaces_follow_the_protocol(protocol, interfaces):
    assert _vpn_interfaces(Config(protocol=protocol)) == interfaces
