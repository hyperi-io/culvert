#  Project:      culvert
#  File:         test_image_pki.py
#  Purpose:      The PKI the image's Easy-RSA signs, and OpenVPN started on it
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Signature algorithms read back with openssl, in culvert's own image."""

import re

import pytest
from kernel import NET, python, shell

pytestmark = pytest.mark.e2e

PKI = "/etc/vpn/pki"
SERVER = {"CULVERT_SERVER_CN": "vpn.example.test"}
INIT = "from lib.pki import init_pki\ninit_pki(cfg)"

# A PKI as an earlier release left it, every signature SHA-256.
SHA256_PKI = f"""
set -e
mkdir -p {PKI}/issued {PKI}/private {PKI}/reqs
cd /usr/share/easy-rsa
export EASYRSA_PKI={PKI} EASYRSA_BATCH=1 EASYRSA_DIGEST=sha256
export EASYRSA_ALGO=ec EASYRSA_CURVE=secp384r1
EASYRSA_REQ_CN="Old CA" ./easyrsa build-ca nopass
EASYRSA_REQ_CN=vpn.example.test ./easyrsa gen-req server nopass
./easyrsa sign-req server server
./easyrsa gen-crl
openvpn --genkey tls-crypt-v2-server {PKI}/tc.key
"""

# A P-384 CA and server certificate held outside culvert, with no CRL.
EXTERNAL_PKI = """
set -e
mkdir -p /tmp/ext && cd /tmp/ext
ec="-newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha384 -days 2"
openssl req -x509 $ec -subj /CN=ca -keyout ca.key -out ca.crt \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=keyCertSign,cRLSign
openssl req -x509 $ec -subj /CN=vpn.example.test -keyout server.key -out server.crt \
    -CA ca.crt -CAkey ca.key -addext extendedKeyUsage=serverAuth \
    -addext keyUsage=digitalSignature
"""
EXTERNAL = {
    **SERVER,
    "CULVERT_PKI_MODE": "external",
    "CULVERT_SECRETS_PROVIDER": "file",
    "CULVERT_SECRETS_CA_CERT_PATH": "/tmp/ext/ca.crt",
    "CULVERT_SECRETS_SERVER_CERT_PATH": "/tmp/ext/server.crt",
    "CULVERT_SECRETS_SERVER_KEY_PATH": "/tmp/ext/server.key",
    "CULVERT_TCP_ENABLED": "true",
    "CULVERT_HTTPS_ENABLED": "true",
}
RENDER = """
from lib.openvpn import (
    configure_servers,
)
from lib.pki import init_pki

init_pki(cfg)
configure_servers(cfg)
"""


def _algorithm(kind: str, path: str) -> str:
    text = shell(NET, f"openssl {kind} -in {path} -noout -text").stdout
    found = re.search(r"Signature Algorithm: (\S+)", text)
    assert found, text
    return found[1]


def _certificate(name: str) -> str:
    return _algorithm("x509", f"{PKI}/{name}")


def _crl() -> str:
    return _algorithm("crl", f"{PKI}/crl.pem")


def _issue(name: str) -> str:
    shell(NET, f"generate-client --protocol openvpn --name {name}", env=SERVER)
    return _certificate(f"issued/{name}.crt")


@pytest.mark.usefixtures("kernel")
class TestSignatureDigest:
    """SHA-384 signs what the CA signs, whichever command asks."""

    @pytest.mark.parametrize(
        ("key", "expected"),
        [
            pytest.param({}, "ecdsa-with-SHA384", id="p384"),
            pytest.param(
                {"CULVERT_KEY_TYPE": "rsa", "CULVERT_KEY_SIZE": "2048"},
                "sha384WithRSAEncryption",
                id="rsa",
            ),
        ],
    )
    def test_a_new_pki_is_signed_with_sha384(self, key, expected):
        python(INIT, {**SERVER, **key})
        signed = {
            "ca": _certificate("ca.crt"),
            "server": _certificate("issued/server.crt"),
            "crl at start": _crl(),
        }
        shell(
            NET,
            "generate-client --protocol openvpn --name alice",
            env={**SERVER, **key},
        )
        signed["client"] = _certificate("issued/alice.crt")
        keys = f"{PKI}/private/server.key {PKI}/private/alice.key"
        assert shell(NET, f"stat -c %a {keys}").stdout.split() == ["600", "600"]
        shell(NET, f"cp {PKI}/issued/alice.crt /tmp/alice.crt")
        shell(NET, "revoke-client alice", env={**SERVER, **key})
        refused = shell(
            NET,
            f"openssl verify -crl_check -CAfile {PKI}/ca.crt"
            f" -CRLfile {PKI}/crl.pem /tmp/alice.crt",
            check=False,
        )
        assert "certificate revoked" in refused.stdout + refused.stderr
        signed["crl after revoke"] = _crl()
        shell(NET, "update-crl", env={**SERVER, **key})
        signed["crl after update"] = _crl()

        assert signed == dict.fromkeys(signed, expected)

    def test_an_older_ca_stays_and_signs_with_sha384_from_now(self):
        shell(NET, SHA256_PKI)
        kept = f"sha256sum {PKI}/ca.crt {PKI}/issued/server.crt"
        before = shell(NET, kept).stdout

        python(INIT, SERVER)
        client = _issue("alice")
        shell(NET, f"openssl verify -CAfile {PKI}/ca.crt {PKI}/issued/alice.crt")
        shell(NET, "revoke-client alice", env=SERVER)

        assert shell(NET, kept).stdout == before
        assert _certificate("ca.crt") == "ecdsa-with-SHA256"
        assert client == "ecdsa-with-SHA384"
        assert _crl() == "ecdsa-with-SHA384"


@pytest.mark.usefixtures("kernel")
class TestCrlReadableByOpenVpn:
    """OpenVPN reads the list again as nobody, at every handshake."""

    DIR = "/tmp/shared/outer/pki"
    CHECK = (
        "from pathlib import Path\n"
        "from lib.pki import ensure_crl_readable\n"
        f"cfg.pki_dir = Path('{DIR}')\n"
        "ensure_crl_readable(cfg)"
    )
    AS_NOBODY = "setpriv --reuid=nobody --regid=nogroup --clear-groups test -r"

    @pytest.mark.parametrize(
        ("broken", "starts", "mode"),
        [
            pytest.param("true", True, "755 644", id="readable"),
            pytest.param(f"chmod 700 {DIR}", True, "711 644", id="its-directory"),
            pytest.param(f"chmod 700 {DIR}/..", False, "755 644", id="a-parent"),
            # As an imported PKI arrives.
            pytest.param(f"chmod 600 {DIR}/crl.pem", True, "755 644", id="the-file"),
            pytest.param(
                f"chown 1000 {DIR} && chmod 700 {DIR}",
                False,
                "700 644",
                id="another-owners",
            ),
            pytest.param(
                f"chown 1000 {DIR}/crl.pem && chmod 600 {DIR}/crl.pem",
                False,
                "755 600",
                id="another-owners-file",
            ),
            # Only a regular file has its mode changed, never what a name points at.
            pytest.param(
                f"mv {DIR}/crl.pem {DIR}/real.pem && chmod 600 {DIR}/real.pem"
                f" && ln -s real.pem {DIR}/crl.pem",
                False,
                "755 600",
                id="a-link",
            ),
            pytest.param(
                f"rm {DIR}/crl.pem && mkfifo -m 600 {DIR}/crl.pem",
                False,
                "755 600",
                id="a-pipe",
            ),
        ],
    )
    def test_the_server_starts_only_when_it_can(self, broken, starts, mode):
        shell(
            NET,
            f"mkdir -p {self.DIR} && chmod 755 /tmp/shared /tmp/shared/outer {self.DIR}"
            f" && echo list > {self.DIR}/crl.pem && chmod 644 {self.DIR}/crl.pem"
            f" && {broken}",
        )

        done = python(self.CHECK, SERVER, check=False)

        assert (done.returncode == 0) is starts, done.stdout + done.stderr
        # A refusal names the reason, not just a crash.
        assert ("cannot read" in done.stdout + done.stderr) is not starts
        modes = shell(
            NET, f"stat -L -c %a {self.DIR} {self.DIR}/crl.pem"
        ).stdout.split()
        assert " ".join(modes) == mode
        readable = shell(NET, f"{self.AS_NOBODY} {self.DIR}/crl.pem", check=False)
        assert (readable.returncode == 0) is starts


@pytest.mark.usefixtures("kernel")
def test_stunnel_without_its_own_log_writes_to_stderr():
    """Every log mode relies on the supervisor getting its lines."""
    shell(
        NET,
        "mkdir -p /var/log/vpn && openssl req -x509 -newkey rsa:2048 -nodes"
        " -days 2 -subj /CN=vpn.example.test -keyout /tmp/tls.key -out /tmp/tls.crt",
    )
    https = {
        **SERVER,
        "CULVERT_LOG_MODE": "stdout",
        "CULVERT_HTTPS_ENABLED": "true",
        "CULVERT_STUNNEL_CERT": "/tmp/tls.crt",
        "CULVERT_STUNNEL_KEY": "/tmp/tls.key",
    }
    python("from lib.stunnel import configure_stunnel\nconfigure_stunnel(cfg)", https)

    # Level 5 has the line a clean start writes, which the shipped level leaves out.
    ran = shell(
        NET,
        "sed -i 's/^debug = .*/debug = 5/' /etc/vpn/server/stunnel.conf &&"
        " timeout 3 stunnel /etc/vpn/server/stunnel.conf",
        check=False,
    )

    assert "Configuration successful" in ran.stderr, ran.stdout + ran.stderr


@pytest.mark.usefixtures("kernel")
def test_the_wireguard_tools_sit_where_no_host_profile_attaches():
    """A host's AppArmor profiles attach by /usr/bin and deny /etc/vpn."""
    found = shell(NET, "command -v wg wg-quick").stdout.split()

    assert found == ["/usr/local/bin/wg", "/usr/local/bin/wg-quick"]
    shell(NET, "test ! -e /usr/bin/wg && test ! -e /usr/bin/wg-quick")


@pytest.mark.usefixtures("kernel")
class TestExternalPkiWithoutACrl:
    """A CA that publishes no CRL gets a server that starts once told so."""

    def test_the_server_refuses_until_told_there_is_none(self):
        shell(NET, EXTERNAL_PKI)

        refused = python(RENDER, EXTERNAL, check=False)

        assert refused.returncode != 0
        assert "CULVERT_SECRETS_CRL_PATH" in refused.stdout + refused.stderr

    def test_an_externally_issued_certificate_gets_configs(self):
        """The operator places the CA-signed pair, and generate-client does the rest."""
        env = {
            **EXTERNAL,
            "CULVERT_SECRETS_CRL_PATH": "none",
            "CULVERT_STUNNEL_CERT": "/tmp/ext/server.crt",
            "CULVERT_STUNNEL_KEY": "/tmp/ext/server.key",
        }
        shell(NET, EXTERNAL_PKI)
        python(RENDER, env)
        shell(
            NET,
            "cd /tmp/ext && openssl req -x509 -newkey ec"
            " -pkeyopt ec_paramgen_curve:secp384r1 -nodes -sha384 -days 2"
            " -subj /CN=alice -CA ca.crt -CAkey ca.key"
            " -addext extendedKeyUsage=clientAuth"
            f" -keyout {PKI}/private/alice.key -out {PKI}/issued/alice.crt",
        )

        shell(
            NET,
            "generate-client --protocol openvpn --config-only --name alice",
            env=env,
        )

        config = shell(NET, "cat /etc/vpn/clients/alice-udp-split.ovpn").stdout
        assert "BEGIN OpenVPN tls-crypt-v2 client key" in config

    @pytest.mark.parametrize(
        ("crl", "starts"),
        [
            pytest.param("none", True, id="no-crl"),
            # Configured and never arrived, so no listener may admit anyone.
            pytest.param("/tmp/ext/crl.pem", False, id="crl-never-arrived"),
        ],
    )
    def test_a_listener_starts_only_with_its_list_or_the_waiver(self, crl, starts):
        shell(NET, EXTERNAL_PKI)
        python(RENDER, {**EXTERNAL, "CULVERT_SECRETS_CRL_PATH": crl})
        shell(NET, "mkdir -p /run/vpn /var/log/vpn")

        # Stops each server as soon as it is up. The deadline is long for a slow
        # runner, and inside the 60 s the exec is allowed.
        up = "grep -qs 'Initialization Sequence Completed' /var/log/vpn/openvpn*.log"
        for config in ("server.conf", "server-tcp.conf", "server-https.conf"):
            ran = shell(
                NET,
                "rm -f /var/log/vpn/openvpn*.log;"
                f" timeout 45 openvpn --config /etc/vpn/server/{config} &"
                f" until {up} || ! kill -0 $!; do sleep 0.1; done;"
                " kill $! 2>/dev/null; wait; cat /var/log/vpn/openvpn*.log",
                check=False,
            )
            said = f"{config}:\n{ran.stdout}{ran.stderr}"
            assert ("Initialization Sequence Completed" in said) is starts, said
            assert ("--crl-verify fails" in said) is not starts, said
