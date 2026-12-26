#  Project:      culvert
#  File:         test_shared_pki.py
#  Purpose:      E2E: two servers on one PKI volume
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Two servers on one PKI volume share the CA and the revocation list."""

import subprocess
from collections.abc import Generator

import pytest
from conftest import SHARED_PKI_PROJECT, compose_cmd, tidy_stack
from helpers import container_logs, docker_exec
from tidy import register_teardown

pytestmark = pytest.mark.e2e

FIRST = f"{SHARED_PKI_PROJECT}-first"
SECOND = f"{SHARED_PKI_PROJECT}-second"
PKI = "/etc/vpn/pki"
FOUND = "Local PKI already initialized"


@pytest.fixture(scope="module")
def servers() -> Generator[None]:
    tidy_stack(SHARED_PKI_PROJECT)
    register_teardown(
        f"compose {SHARED_PKI_PROJECT}", lambda: tidy_stack(SHARED_PKI_PROJECT)
    )
    try:
        up = compose_cmd(SHARED_PKI_PROJECT, "up", "--build", "--wait", "-d")
        subprocess.run(up, check=True, timeout=600)
        yield
    finally:
        tidy_stack(SHARED_PKI_PROJECT)


@pytest.mark.usefixtures("servers")
def test_the_second_server_takes_the_pki_it_finds():
    held = f"cd {PKI} && sha256sum ca.crt issued/server.crt tc.key"

    assert FOUND not in container_logs(FIRST)
    assert FOUND in container_logs(SECOND)
    assert docker_exec(SECOND, held).stdout == docker_exec(FIRST, held).stdout


@pytest.mark.usefixtures("servers")
def test_a_client_issued_on_one_server_is_revoked_for_both():
    docker_exec(SECOND, "generate-client --protocol openvpn --name alice", timeout=60)
    docker_exec(FIRST, "test -f /etc/vpn/clients/alice-udp-split.ovpn")
    docker_exec(SECOND, f"cp {PKI}/issued/alice.crt /tmp/alice.crt")
    check = (
        f"openssl verify -crl_check -CAfile {PKI}/ca.crt -CRLfile {PKI}/crl.pem"
        " /tmp/alice.crt"
    )
    docker_exec(SECOND, check)

    docker_exec(FIRST, "revoke-client alice", timeout=60)

    refused = docker_exec(SECOND, check, check=False)
    assert refused.returncode != 0
    assert "certificate revoked" in refused.stdout + refused.stderr
