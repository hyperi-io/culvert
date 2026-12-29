#  Project:      culvert
#  File:         test_generate_client.py
#  Purpose:      Tests for generate-client's issued OpenVPN and WireGuard configs
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""generate-client, run end to end against a real PKI in a temporary directory.

The certificate is pre-issued, so every run uses --config-only: Easy-RSA is not
on a CI runner, and the part that differs between clients is the config text.
`openssl x509` is called for real to extract the certificate the configs embed.
"""

import base64
import importlib.util
import re
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import lib.pki
import pytest
from lib import openvpn
from lib.config import Config
from lib.pki import client_tc_key_path
from lib.wireguard import derive_public_key
from scalo.logger import logger

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "generate-client.py"

SERVER_CN = "vpn.example.test"
CLIENT = "alice"
SIBLING = f"{CLIENT}-laptop"
TC_KEY = (
    "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n"
    "dGxzLWNyeXB0LXYyIHRlc3Qga2V5\n"
    "-----END OpenVPN tls-crypt-v2 client key-----\n"
)
# Easy-RSA writes a human-readable dump above the PEM block of an issued cert.
CERT_TEXT_DUMP = "Certificate:\n    Data:\n        Version: 3 (0x2)\n"
PUBKEY_1 = "AliceSlot1PublicKey000000000000000000000000="
PUBKEY_2 = "AliceSlot2PublicKey000000000000000000000000="
SERVER_PRIVATE = base64.b64encode(b"s" * 32).decode()
# An openvpn that writes the key at its last argument, then exits as told.
FAKE_OPENVPN = """#!/bin/sh
for made; do :; done
printf 'half a key' > "$made"
exit {status}
"""
TWO_SLOTS = (
    "--protocol",
    "wireguard",
    "--name",
    CLIENT,
    "--pubkey",
    PUBKEY_1,
    "--pubkey",
    PUBKEY_2,
)


def _module():
    """Load generate-client.py, whose filename is not a valid module name."""
    spec = importlib.util.spec_from_file_location("generate_client_script", SCRIPT)
    assert spec is not None and spec.loader is not None, f"cannot load {SCRIPT}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def pki(tmp_path, issue_cert, wg):
    """A PKI holding a CA, one issued client and a WireGuard server keypair."""
    pki_dir = tmp_path / "pki"
    for sub in ("issued", "private", "wireguard"):
        (pki_dir / sub).mkdir(parents=True)

    ca = issue_cert("culvert-test-ca", is_ca=True)
    client = issue_cert(CLIENT, issuer=ca)
    (pki_dir / "ca.crt").write_bytes(ca.cert_pem)
    (pki_dir / "issued" / f"{CLIENT}.crt").write_text(
        CERT_TEXT_DUMP + client.cert_pem.decode(), encoding="utf-8"
    )
    (pki_dir / "private" / f"{CLIENT}.key").write_bytes(client.key_pem)
    (pki_dir / "tls-crypt-v2").mkdir()
    (pki_dir / "tls-crypt-v2" / f"{CLIENT}.key").write_text(TC_KEY, encoding="utf-8")

    wg_dir = pki_dir / "wireguard"
    server_public = derive_public_key(SERVER_PRIVATE)
    (wg_dir / "server_private.key").write_text(SERVER_PRIVATE + "\n", encoding="utf-8")
    (wg_dir / "server_public.key").write_text(server_public + "\n", encoding="utf-8")
    return SimpleNamespace(
        dir=pki_dir,
        server_public=server_public,
        ca=ca,
        ca_cert_pem=ca.cert_pem.decode(),
        client_cert_pem=client.cert_pem.decode(),
    )


class Runner:
    """generate-client's main(), plus the paths a test inspects afterwards."""

    def __init__(self, module, out: Path, wg_conf: Path, monkeypatch) -> None:
        self.module = module
        self.out = out
        self.wg_conf = wg_conf
        self._monkeypatch = monkeypatch

    def __call__(self, *args: str) -> Path:
        argv = ["generate-client", "--output", str(self.out), *args]
        self._monkeypatch.setattr(sys, "argv", argv)
        self.module.main()
        return self.out


@pytest.fixture
def run(tmp_path, pki, clean_env, monkeypatch):
    """Call generate-client's main() with CLI args, PKI and outputs under tmp_path."""
    monkeypatch.setenv("CULVERT_SERVER_CN", SERVER_CN)
    module = _module()
    wg_conf = tmp_path / "server" / "wg0.conf"
    wg_conf.parent.mkdir()

    real_from_settings = Config.from_settings

    def from_settings():
        cfg = real_from_settings()
        cfg.pki_dir = pki.dir
        cfg.wg_conf = wg_conf
        return cfg

    monkeypatch.setattr(Config, "from_settings", staticmethod(from_settings))
    return Runner(module, tmp_path / "clients", wg_conf, monkeypatch)


class TestOpenVpnConfigs:
    """The six listener x tunnel-mode configs a client is issued."""

    def test_issues_one_config_per_listener_and_mode(self, run):
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        assert sorted(p.name for p in out.glob("*.ovpn")) == [
            f"{CLIENT}-{proto}-{mode}.ovpn"
            for proto in ("https", "tcp", "udp")
            for mode in ("full", "split")
        ]

    def test_configs_embed_the_client_material(self, run, pki):
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)

        for path in sorted(out.glob("*.ovpn")):
            text = path.read_text(encoding="utf-8")
            assert f"<ca>\n{pki.ca_cert_pem}</ca>" in text, path.name
            assert f"<cert>\n{pki.client_cert_pem}</cert>" in text, path.name
            assert f"<tls-crypt-v2>\n{TC_KEY}</tls-crypt-v2>" in text, path.name
            assert "BEGIN PRIVATE KEY" in text, path.name
            assert f"verify-x509-name {SERVER_CN} name" in text, path.name
            lines = text.splitlines()
            for directive in ("client", "tls-version-min 1.3", "cipher AES-256-GCM"):
                assert directive in lines, path.name

    def test_certificate_text_dump_is_not_embedded(self, run):
        """Only the PEM block goes in. The dump above it is not a certificate."""
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        text = (out / f"{CLIENT}-udp-split.ovpn").read_text(encoding="utf-8")
        assert "Certificate:" not in text

    def test_configs_are_private_to_the_owner(self, run):
        """Each config carries the client's private key."""
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        for path in out.glob("*.ovpn"):
            assert stat.S_IMODE(path.stat().st_mode) == 0o600, path.name

    def test_each_listener_dials_its_own_remote(self, run):
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)

        def remote(name):
            text = (out / f"{CLIENT}-{name}-split.ovpn").read_text(encoding="utf-8")
            return [line for line in text.splitlines() if line.startswith("remote ")]

        assert remote("udp") == [f"remote {SERVER_CN} 1194 udp"]
        assert remote("tcp") == [f"remote {SERVER_CN} 1194 tcp"]
        # The HTTPS listener is reached through a local stunnel.
        assert remote("https") == ["remote 127.0.0.1 1195 tcp"]

    def test_split_carries_extra_routes_and_full_redirects(self, run):
        out = run(
            "--protocol",
            "openvpn",
            "--config-only",
            "--name",
            CLIENT,
            "--routes",
            "10.1.0.0/16, 192.168.5.0/24",
        )
        split = (out / f"{CLIENT}-udp-split.ovpn").read_text(encoding="utf-8")
        full = (out / f"{CLIENT}-udp-full.ovpn").read_text(encoding="utf-8")

        assert "route 10.1.0.0/16\n" in split
        assert "route 192.168.5.0/24\n" in split
        assert "redirect-gateway" not in split
        assert "block-ipv6" not in split
        # The tunnel carries IPv4 only, so a full tunnel routes IPv6 in and drops
        # it there rather than letting a dual-stack client send it outside.
        assert "redirect-gateway def1 bypass-dhcp\n" in full
        assert "\nroute-ipv6 2000::/3\n" in full
        assert "\nblock-ipv6\n" in full
        # ifconfig-ipv6 would make a client with IPv6 disabled exit at connect.
        assert "ifconfig-ipv6" not in full
        assert "route 10.1.0.0/16" not in full

    def test_https_listener_gets_a_tls_1_3_stunnel_config(self, run):
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        stunnel = (out / f"{CLIENT}-stunnel.conf").read_text(encoding="utf-8")

        assert "sslVersionMin = TLSv1.3" in stunnel
        assert f"connect = {SERVER_CN}:443" in stunnel
        assert f"checkHost = {SERVER_CN}" in stunnel

    def test_stunnel_takes_an_ipv6_server_without_brackets(self, run, monkeypatch):
        """stunnel fails to resolve `[addr]:443`, and takes `addr:443`."""
        monkeypatch.setenv("CULVERT_EXTERNAL_ENDPOINT", "[2001:db8::10]")

        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)

        stunnel = (out / f"{CLIENT}-stunnel.conf").read_text(encoding="utf-8")
        assert "connect = 2001:db8::10:443\n" in stunnel

    def test_files_are_bundled_into_the_clients_zip(self, run):
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        with zipfile.ZipFile(out / f"{CLIENT}.zip") as zf:
            names = set(zf.namelist())
        assert f"{CLIENT}-udp-split.ovpn" in names
        assert f"{CLIENT}-stunnel.conf" in names


class TestProxyMode:
    """The proxy is stunnel's to speak to: OpenVPN's own remote is loopback."""

    def test_openvpn_config_has_no_http_proxy_directive(self, run):
        out = run(
            "--protocol",
            "openvpn",
            "--config-only",
            "--name",
            CLIENT,
            "--proxy",
            "proxy.corp.example:8080",
        )
        for mode in ("split", "full"):
            text = (out / f"{CLIENT}-proxy-{mode}.ovpn").read_text(encoding="utf-8")
            assert "http-proxy" not in text
            assert "remote 127.0.0.1 1195 tcp" in text
            assert "PROXY MODE" in text
            assert ("redirect-gateway" in text) is (mode == "full")
        # The direct configs beside them are not marked as going through one.
        direct = (out / f"{CLIENT}-https-split.ovpn").read_text(encoding="utf-8")
        assert "PROXY MODE" not in direct

    def test_stunnel_connects_through_the_proxy(self, run):
        out = run(
            "--protocol",
            "openvpn",
            "--config-only",
            "--name",
            CLIENT,
            "--proxy",
            "proxy.corp.example:8080",
        )
        stunnel = (out / f"{CLIENT}-proxy-stunnel.conf").read_text(encoding="utf-8")

        assert "connect = proxy.corp.example:8080" in stunnel
        assert "protocol = connect" in stunnel
        assert f"protocolHost = {SERVER_CN}:443" in stunnel
        assert "# protocolAuthentication = basic" in stunnel

    def test_proxy_auth_writes_live_placeholders(self, run):
        out = run(
            "--protocol",
            "openvpn",
            "--config-only",
            "--name",
            CLIENT,
            "--proxy",
            "proxy.corp.example:8080",
            "--proxy-auth",
        )
        stunnel = (out / f"{CLIENT}-proxy-stunnel.conf").read_text(encoding="utf-8")
        assert "\nprotocolAuthentication = basic\n" in stunnel
        assert "protocolUsername = CHANGE_ME" in stunnel

    def test_proxy_run_keeps_the_direct_stunnel_config(self, run):
        """Both are built from the same branch. A shared name lost the direct one."""
        out = run(
            "--protocol",
            "openvpn",
            "--config-only",
            "--name",
            CLIENT,
            "--proxy",
            "proxy.corp.example:8080",
        )
        direct = (out / f"{CLIENT}-stunnel.conf").read_text(encoding="utf-8")
        assert f"connect = {SERVER_CN}:443" in direct
        assert "protocol = connect" not in direct


class TestRouteToTheServer:
    """A full tunnel must not carry stunnel's own connection to the server."""

    ROUTE = "255.255.255.255 net_gateway"

    def _routes(self, out: Path, name: str) -> list[str]:
        text = (out / name).read_text(encoding="utf-8")
        return [line for line in text.splitlines() if line.endswith(self.ROUTE)]

    @pytest.mark.parametrize(
        ("env", "peer"),
        [
            pytest.param({}, SERVER_CN, id="name"),
            pytest.param(
                {"CULVERT_EXTERNAL_ENDPOINT": "203.0.113.10"},
                "203.0.113.10",
                id="address",
            ),
        ],
    )
    def test_an_https_full_tunnel_routes_the_server_outside(
        self, run, monkeypatch, env, peer
    ):
        for name, value in env.items():
            monkeypatch.setenv(name, value)

        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)

        assert self._routes(out, f"{CLIENT}-https-full.ovpn") == [
            f"route {peer} {self.ROUTE}"
        ]
        for config in ("https-split", "udp-full", "tcp-full"):
            assert self._routes(out, f"{CLIENT}-{config}.ovpn") == [], config

    def test_a_server_that_pushes_a_full_tunnel_covers_the_split_file(
        self, run, monkeypatch
    ):
        monkeypatch.setenv("CULVERT_FULL_TUNNEL", "true")

        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)

        assert self._routes(out, f"{CLIENT}-https-split.ovpn") == [
            f"route {SERVER_CN} {self.ROUTE}"
        ]

    def test_behind_a_proxy_the_proxy_is_routed_outside(self, run):
        out = run(
            "--protocol",
            "openvpn",
            "--config-only",
            "--name",
            CLIENT,
            "--proxy",
            "proxy.corp.example:8080",
        )

        assert self._routes(out, f"{CLIENT}-proxy-full.ovpn") == [
            f"route proxy.corp.example {self.ROUTE}"
        ]

    def test_an_ipv6_server_gets_no_ipv4_route(self, run, monkeypatch):
        monkeypatch.setenv("CULVERT_EXTERNAL_ENDPOINT", "[2001:db8::10]")

        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)

        assert self._routes(out, f"{CLIENT}-https-full.ovpn") == []


@pytest.fixture
def issue_client(pki, issue_cert):
    """Return a function that issues another named client's PKI material."""

    def issue(name: str):
        client = issue_cert(name, issuer=pki.ca)
        (pki.dir / "issued" / f"{name}.crt").write_bytes(client.cert_pem)
        (pki.dir / "private" / f"{name}.key").write_bytes(client.key_pem)
        client_tc_key_path(pki.dir, name).write_text(TC_KEY, encoding="utf-8")
        return client

    return issue


class TestClientNamePrefix:
    """A client whose name prefixes another's must not take that client's files.

    Client names may contain "-", so "alice" is a prefix of "alice-laptop".
    """

    @pytest.fixture
    def sibling(self, issue_client):
        """Issue a second client whose name extends CLIENT's."""
        return issue_client(SIBLING)

    def test_zip_holds_only_this_clients_files(self, run, sibling):
        run("--protocol", "openvpn", "--config-only", "--name", SIBLING)
        run("--protocol", "wireguard", "--name", SIBLING, "--pubkey", PUBKEY_2)
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)

        with zipfile.ZipFile(out / f"{CLIENT}.zip") as zf:
            names = sorted(zf.namelist())
            bundled = b"".join(zf.read(name) for name in names)

        assert sibling.key_pem not in bundled
        assert names == sorted(
            [
                *(
                    f"{CLIENT}-{proto}-{mode}.ovpn"
                    for proto in ("https", "tcp", "udp")
                    for mode in ("full", "split")
                ),
                f"{CLIENT}-stunnel.conf",
            ]
        )

    def test_longer_clients_zip_holds_only_its_own_files(self, run, sibling):
        run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        out = run("--protocol", "openvpn", "--config-only", "--name", SIBLING)

        with zipfile.ZipFile(out / f"{SIBLING}.zip") as zf:
            names = zf.namelist()

        assert names
        assert all(name.startswith(f"{SIBLING}-") for name in names)


class TestProxySuffixName:
    """A client named "<x>-proxy" would overwrite client "<x>"'s --proxy stunnel config.

    Both write "<x>-proxy-stunnel.conf", so the name is refused at issue time.
    """

    @pytest.mark.parametrize("name", ["alice-proxy", "alice-PROXY", "Alice-Proxy"])
    def test_name_is_refused_before_anything_is_written(
        self, run, issue_client, tmp_path, name
    ):
        issue_client(name)

        with pytest.raises(SystemExit) as exc_info:
            run("--protocol", "openvpn", "--config-only", "--name", name)

        assert exc_info.value.code == 1
        assert not (tmp_path / "clients").exists()

    def test_refused_client_leaves_the_proxy_stunnel_config_intact(
        self, run, issue_client
    ):
        out = run(
            "--protocol",
            "openvpn",
            "--config-only",
            "--name",
            CLIENT,
            "--proxy",
            "proxy.corp.example:8080",
        )
        stunnel = out / f"{CLIENT}-proxy-stunnel.conf"
        before = stunnel.read_bytes()
        issue_client(f"{CLIENT}-proxy")

        with pytest.raises(SystemExit):
            run("--protocol", "openvpn", "--config-only", "--name", f"{CLIENT}-proxy")

        assert stunnel.read_bytes() == before

    @pytest.mark.parametrize("name", ["proxy-alice", "alicproxy", "alice_proxy"])
    def test_other_names_containing_proxy_are_issued(self, run, issue_client, name):
        issue_client(name)

        out = run("--protocol", "openvpn", "--config-only", "--name", name)

        assert (out / f"{name}-stunnel.conf").exists()


class TestStatusReport:
    """--status compares each issued client with what generate-client writes today."""

    def test_a_fresh_issue_is_current_and_exits_0(self, run, pki, capsys):
        (pki.dir / "issued" / "server.crt").write_text("server", encoding="utf-8")
        run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        capsys.readouterr()

        with pytest.raises(SystemExit) as exc_info:
            run("--status")

        assert exc_info.value.code == 0
        assert capsys.readouterr().out == f"CURRENT {CLIENT}\n"

    def test_a_moved_port_is_stale_and_exits_1(self, run, monkeypatch, capsys):
        run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        monkeypatch.setenv("CULVERT_UDP_PORT", "1195")
        capsys.readouterr()

        with pytest.raises(SystemExit) as exc_info:
            run("--status")

        assert exc_info.value.code == 1
        assert capsys.readouterr().out == f"STALE {CLIENT}: openvpn.udp_port\n"

    def test_a_broken_registry_does_not_stop_the_issue(self, run, pki):
        (pki.dir / "client-config-state.json").write_text("{", encoding="utf-8")

        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)

        assert (out / f"{CLIENT}-udp-split.ovpn").exists()
        assert (out / f"{CLIENT}.zip").exists()


class TestRefusals:
    """Each refusal exits non-zero before anything is written."""

    @pytest.mark.parametrize(
        "args",
        [
            pytest.param(("--name", "../ca"), id="path-traversal-name"),
            pytest.param(("--proxy", "not a proxy"), id="malformed-proxy"),
            pytest.param(
                ("--protocol", "openvpn", "--pubkey", PUBKEY_1),
                id="pubkey-without-wireguard",
            ),
            pytest.param(("--pubkey", "short="), id="malformed-pubkey"),
            pytest.param(("--pubkey", PUBKEY_1, "--pubkey", PUBKEY_1), id="dup-pubkey"),
        ],
    )
    def test_invalid_arguments_exit(self, run, tmp_path, args):
        with pytest.raises(SystemExit) as exc_info:
            run("--name", CLIENT, *args)
        assert exc_info.value.code == 1
        assert not (tmp_path / "clients").exists()

    def test_several_pubkeys_need_sharing_enabled(self, run, monkeypatch):
        monkeypatch.setenv("CULVERT_ALLOW_SHARED_CLIENTS", "false")
        with pytest.raises(SystemExit) as exc_info:
            run("--name", CLIENT, "--pubkey", PUBKEY_1, "--pubkey", PUBKEY_2)
        assert exc_info.value.code == 1

    def test_uninitialised_pki_exits(self, run, pki):
        (pki.dir / "ca.crt").unlink()
        with pytest.raises(SystemExit) as exc_info:
            run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        assert exc_info.value.code == 1

    def test_config_only_needs_an_existing_certificate(self, run):
        with pytest.raises(SystemExit) as exc_info:
            run("--protocol", "openvpn", "--config-only", "--name", "bob")
        assert exc_info.value.code == 1

    def test_existing_certificate_is_not_reissued(self, run, pki):
        """Re-issuing would orphan the old certificate without revoking it."""
        before = (pki.dir / "issued" / f"{CLIENT}.crt").read_bytes()
        with pytest.raises(SystemExit) as exc_info:
            run("--protocol", "openvpn", "--name", CLIENT)
        assert exc_info.value.code == 1
        assert (pki.dir / "issued" / f"{CLIENT}.crt").read_bytes() == before

    def test_unknown_listener_is_a_programming_error(self, run, tmp_path):
        cfg = Config.from_settings()
        with pytest.raises(ValueError, match="Unknown protocol"):
            run.module.generate_ovpn_config(
                CLIENT, "split", tmp_path / "x.ovpn", "sctp", cfg
            )


class TestWireGuardClientSideKeys:
    """Supplied public keys: one device slot each, no private key embedded."""

    def test_issues_split_and_full_per_slot(self, run):
        out = run(*TWO_SLOTS)
        assert sorted(p.name for p in (out / CLIENT).glob("*.conf")) == [
            "wg-full.conf",
            "wg-split.conf",
            "wg2-full.conf",
            "wg2-split.conf",
        ]

    def test_configs_carry_no_private_key_and_distinct_addresses(self, run, pki):
        out = run(*TWO_SLOTS)
        first = (out / CLIENT / "wg-split.conf").read_text(encoding="utf-8")
        second = (out / CLIENT / "wg2-split.conf").read_text(encoding="utf-8")

        assert "PrivateKey = YOUR_PRIVATE_KEY_HERE" in first
        assert f"PublicKey = {pki.server_public}" in first
        assert f"Endpoint = {SERVER_CN}:51820" in first
        assert "Address = 10.8.3.2/32" in first
        assert "Address = 10.8.3.3/32" in second

    def test_split_routes_only_the_tunnel_network(self, run):
        out = run("--protocol", "wireguard", "--name", CLIENT, "--pubkey", PUBKEY_1)
        split = (out / CLIENT / "wg-split.conf").read_text(encoding="utf-8")
        full = (out / CLIENT / "wg-full.conf").read_text(encoding="utf-8")
        assert "AllowedIPs = 10.8.3.0/24" in split
        assert "AllowedIPs = 0.0.0.0/0, ::/0" in full

    def test_the_peer_key_file_is_replaced_and_never_rewritten(self, run, pki):
        """A reader of the old file never sees part of the new key."""
        peer = pki.dir / "wireguard" / "peers" / f"{CLIENT}.pub"
        peer.parent.mkdir()
        peer.write_text("OldPublic=\n", encoding="utf-8")
        held = pki.dir / "held"
        held.hardlink_to(peer)

        run("--protocol", "wireguard", "--name", CLIENT, "--pubkey", PUBKEY_1)

        assert peer.read_text(encoding="utf-8") == f"{PUBKEY_1}\n"
        assert held.read_text(encoding="utf-8") == "OldPublic=\n"

    def test_server_config_gains_a_peer_per_slot(self, run):
        """Issuing rewrites the config the running server reads."""
        run(*TWO_SLOTS)
        server = run.wg_conf.read_text(encoding="utf-8")
        assert server.count("[Peer]") == 2
        assert f"PublicKey = {PUBKEY_1}" in server
        assert f"PublicKey = {PUBKEY_2}" in server
        assert stat.S_IMODE(run.wg_conf.stat().st_mode) == 0o600

    def test_every_config_is_named_as_wg_quick_needs(self, run, monkeypatch):
        """wg-quick and the Android app take the interface name from the file name.

        Linux allows 15 characters, so "<client>-wg-https-split" fits no client
        name at all, the 15-character default vpn-example-com included.
        """
        monkeypatch.setenv("CULVERT_WG_HTTPS_TUNNEL_ENABLED", "true")
        name = "vpn-example-com"
        out = run(
            "--protocol",
            "wireguard",
            "--name",
            name,
            "--pubkey",
            PUBKEY_1,
            "--pubkey",
            PUBKEY_2,
        )
        configs = sorted((out / name).glob("*.conf"))
        assert len(configs) == 8
        for path in configs:
            assert re.fullmatch(r"[a-zA-Z0-9_=+.-]{1,15}", path.stem), path.name

    def test_https_tunnel_variants_when_enabled(self, run, monkeypatch):
        monkeypatch.setenv("CULVERT_WG_HTTPS_TUNNEL_ENABLED", "true")
        out = run("--protocol", "wireguard", "--name", CLIENT, "--pubkey", PUBKEY_1)
        tunnelled = (out / CLIENT / "wg-https-split.conf").read_text(encoding="utf-8")
        assert "Endpoint = 127.0.0.1:51820" in tunnelled
        assert f"wss://{SERVER_CN}:4443" in tunnelled

    def test_the_bundle_carries_the_full_tunnel_host_route(self, run, monkeypatch):
        """The client's gateway is unknowable here, so the config names the command."""
        monkeypatch.setenv("CULVERT_WG_HTTPS_TUNNEL_ENABLED", "true")
        out = run("--protocol", "wireguard", "--name", CLIENT, "--pubkey", PUBKEY_1)
        with zipfile.ZipFile(out / f"{CLIENT}.zip") as zf:
            full = zf.read("wg-https-full.conf").decode()
        route = f"sudo ip route add <address of {SERVER_CN}> via <gateway>"
        assert f"#   Linux:   {route}\n" in full


class TestSharedWireGuardKey:
    """A peer written here would be one the other servers do not have."""

    @pytest.fixture
    def shared(self, run, monkeypatch, tmp_path):
        monkeypatch.setenv("CULVERT_PKI_MODE", "external")
        monkeypatch.setenv("CULVERT_SECRETS_PROVIDER", "file")
        for name in ("CA_CERT", "SERVER_CERT", "SERVER_KEY", "WG_SERVER_KEY"):
            monkeypatch.setenv(f"CULVERT_SECRETS_{name}_PATH", str(tmp_path / name))
        monkeypatch.setenv("CULVERT_SECRETS_WG_PEERS_PATH", str(tmp_path / "peers"))
        return run

    @pytest.mark.parametrize(
        "args",
        [
            pytest.param(("--protocol", "wireguard"), id="wireguard"),
            # Without --config-only, external PKI stops an `all` run before the
            # WireGuard guard matters.
            pytest.param(("--config-only",), id="all"),
            pytest.param(
                ("--protocol", "wireguard", "--pubkey", PUBKEY_1), id="pubkey"
            ),
        ],
    )
    def test_no_wireguard_client_is_issued(self, shared, pki, args):
        with pytest.raises(SystemExit) as exc_info:
            shared(*args, "--name", CLIENT)
        assert exc_info.value.code == 1
        assert not shared.wg_conf.exists()
        assert not (pki.dir / "wireguard" / "peers").exists()
        assert not (pki.dir / "wireguard" / "allocations.json").exists()

    def test_openvpn_files_are_still_issued(self, shared):
        out = shared("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        assert (out / f"{CLIENT}-udp-split.ovpn").is_file()

    @pytest.mark.parametrize("issued", [True, False], ids=["issued", "not-issued"])
    def test_a_server_start_still_gets_them(
        self, shared, pki, monkeypatch, tmp_path, issued
    ):
        """auto_generate_clients asks for nothing generate-client refuses."""
        # The server names its own client after its CN, and has no CA key to sign one.
        monkeypatch.setenv("CULVERT_SERVER_CN", CLIENT)
        if not issued:
            (pki.dir / "issued" / f"{CLIENT}.crt").unlink()
        clients = tmp_path / "mounted"
        clients.mkdir()
        ran = []

        def in_process(command, **_kwargs):
            ran.append(command)
            code = 0
            try:
                shared(*command[1:])
            except SystemExit:
                code = 1
            return subprocess.CompletedProcess(command, code, "", "")

        monkeypatch.setattr(openvpn, "CLIENTS_DIR", clients)
        monkeypatch.setattr(openvpn, "run", in_process)
        cfg = Config.from_settings()
        cfg.pki_dir, cfg.protocol = pki.dir, "both"

        openvpn.auto_generate_clients(cfg)

        assert (clients / f"{CLIENT}-udp-split.ovpn").is_file() is issued
        assert len(ran) == issued
        assert not list(clients.rglob("wg*.conf"))


class TestResultLine:
    """A successful run prints one stdout line and logs no routine progress at INFO."""

    def test_config_only_names_the_count_the_directory_and_the_bundle(
        self, run, capsys
    ):
        out = run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        assert capsys.readouterr().out == (
            f"Regenerated {CLIENT}: 6 OpenVPN configs in {out}, "
            f"bundled as {CLIENT}.zip\n"
        )

    def test_both_protocols_count_every_wireguard_config(self, run, capsys):
        # Supplied public keys skip `wg genkey`, which needs wireguard-tools.
        out = run(
            "--config-only",
            "--name",
            CLIENT,
            "--pubkey",
            PUBKEY_1,
            "--pubkey",
            PUBKEY_2,
        )
        assert capsys.readouterr().out == (
            f"Regenerated {CLIENT}: 6 OpenVPN configs and 4 WireGuard configs "
            f"in {out}, bundled as {CLIENT}.zip\n"
        )

    def test_proxy_configs_are_counted(self, run, capsys):
        out = run(
            "--protocol",
            "openvpn",
            "--config-only",
            "--name",
            CLIENT,
            "--proxy",
            "proxy.corp.example:8080",
        )
        assert capsys.readouterr().out.startswith(
            f"Regenerated {CLIENT}: 8 OpenVPN configs in {out},"
        )

    def test_a_plain_openvpn_run_logs_nothing_at_info(self, run):
        from scalo.logger import logger

        records = []
        sink_id = logger.add(
            lambda message: records.append(message.record), level="INFO"
        )
        try:
            run("--protocol", "openvpn", "--config-only", "--name", CLIENT)
        finally:
            logger.remove(sink_id)
        assert [record["message"] for record in records] == []


@pytest.mark.parametrize(
    ("key", "ok"),
    [
        (PUBKEY_1, True),
        (PUBKEY_1 + "\n", False),
        (PUBKEY_1 + "\r", False),
        (PUBKEY_1[:-1] + "\x00", False),
        ("\n" + PUBKEY_1, False),
        (PUBKEY_1[1:], False),
        ("", False),
        ("A" * 10_000 + "=", False),
    ],
)
def test_wireguard_pubkey_validation(key, ok):
    """A key is written into wg0.conf, so it must be one line of exactly 44 characters."""
    assert _module().validate_wg_pubkey(key) is ok


@pytest.mark.parametrize(
    ("proxy", "ok"),
    [
        ("proxy.example.test:3128", True),
        ("10.0.0.1:80", True),
        ("h:80\n", False),
        ("h:80\r", False),
        ("h\x00:80", False),
        ("h:", False),
        (":80", False),
        ("h:123456", False),
        ("h:65535", True),
        ("h:65536", False),
        ("h:0", False),
        ("a" * 254 + ":80", False),
        ("h:80 extra", False),
    ],
)
def test_proxy_validation(proxy, ok):
    """A proxy reaches the client config as one host:port line."""
    assert _module().validate_proxy(proxy) is ok


def test_a_failed_signing_leaves_no_key_to_block_the_retry(
    run, pki, easyrsa, monkeypatch
):
    monkeypatch.setenv("FAKE_EASYRSA_FAIL", "sign-req")
    lines: list[str] = []
    sink = logger.add(lines.append, level="ERROR", format="{message}")
    try:
        with pytest.raises(SystemExit):
            run.module.generate_certificate("carol", 30, pki.dir)
    finally:
        logger.remove(sink)

    assert "sign-req failed: Easy-RSA error" in "".join(lines)
    assert not (pki.dir / "private" / "carol.key").exists()
    assert not (pki.dir / "reqs" / "carol.req").exists()


@pytest.mark.parametrize("status", [1, 0], ids=["dies", "succeeds"])
@pytest.mark.parametrize("kind", ["server", "client"])
def test_a_tls_crypt_key_is_written_whole_or_not_at_all(
    run, pki, tmp_path, monkeypatch, kind, status
):
    bin_dir = tmp_path / "openvpn-bin"
    bin_dir.mkdir()
    stand_in = bin_dir / "openvpn"
    stand_in.write_text(FAKE_OPENVPN.format(status=status), encoding="utf-8")
    stand_in.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    if kind == "server":
        key = pki.dir / "tc.key"

        def make():
            lib.pki.generate_tc_key(pki.dir)

    else:
        # A client with no key yet.
        key = client_tc_key_path(pki.dir, "carol")

        def make():
            run.module.generate_tc_client_key("carol", pki.dir)

    before = sorted(p.name for p in key.parent.iterdir())

    if status:
        with pytest.raises(subprocess.CalledProcessError):
            make()
        assert sorted(p.name for p in key.parent.iterdir()) == before
    else:
        make()
        assert key.read_text(encoding="utf-8") == "half a key"
        assert stat.S_IMODE(key.stat().st_mode) == 0o600
        after = sorted(p.name for p in key.parent.iterdir())
        assert after == sorted([*before, key.name])
