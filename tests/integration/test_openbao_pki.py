#  Project:      culvert
#  File:         test_openbao_pki.py
#  Purpose:      Integration test: fetch PKI certs from real OpenBao
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""
Integration test: fetch PKI certs from real OpenBao.

It writes to the server it is given, so it takes CULVERT_TEST_OPENBAO_ADDR and
CULVERT_TEST_OPENBAO_TOKEN and never the OPENBAO_ADDR a shell may already hold.
Skipped if not set.
"""

import json
import os
import ssl
import urllib.request
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta

import pytest

ADDR = os.environ.get("CULVERT_TEST_OPENBAO_ADDR", "")
TOKEN = os.environ.get("CULVERT_TEST_OPENBAO_TOKEN", "")

pytestmark = pytest.mark.skipif(
    not ADDR, reason="CULVERT_TEST_OPENBAO_ADDR not set - no OpenBao to write to"
)

# A prefix of this run's own, so it removes nothing it did not write.
RUN = f"culvert-test-{uuid.uuid4().hex[:12]}"
SECRET_BASE = f"secret/data/{RUN}"


def _bao_request(method: str, path: str, data: dict | None = None):
    """Make an HTTP request to OpenBao."""
    headers = {
        "X-Vault-Token": TOKEN,
        "Content-Type": "application/json",
    }

    url = f"{ADDR.rstrip('/')}/v1/{path}"
    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)

    ctx = ssl.create_default_context()
    skip = os.environ.get("OPENBAO_SKIP_VERIFY", "").lower()
    if skip in ("1", "true"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    return urllib.request.urlopen(req, timeout=10, context=ctx)


@pytest.fixture
def store() -> Generator:
    """Write a secret under this run's prefix, and remove what was written."""
    written = set()

    def _store(name: str, content: str) -> None:
        _bao_request("POST", f"{SECRET_BASE}/{name}", {"data": {"value": content}})
        written.add(name)

    yield _store

    # Every one is tried, so one failed delete leaves no other secret behind.
    left = []
    for name in written:
        try:
            _bao_request("DELETE", f"secret/metadata/{RUN}/{name}")
        except OSError as exc:
            left.append(f"{name}: {exc}")
    assert not left, left


def _config(pki, **extra):
    from lib.config import Config

    return Config(
        pki_mode="external",
        pki_dir=pki,
        secrets_provider="openbao",
        secrets_openbao_address=ADDR,
        secrets_openbao_auth_method="token",
        secrets_openbao_token=TOKEN,
        secrets_ca_cert_path=f"{SECRET_BASE}/ca-cert",
        secrets_server_cert_path=f"{SECRET_BASE}/server-cert",
        secrets_server_key_path=f"{SECRET_BASE}/server-key",
        **extra,
    )


@pytest.fixture
def openbao_test_secrets(issue_cert, store):
    """Store a real CA, server certificate and key in OpenBao.

    Real material, because the fetch accepts only a server certificate that
    verifies against the CA and matches the key.
    """
    ca = issue_cert("culvert-integration-ca", is_ca=True)
    server = issue_cert("culvert-integration-server", issuer=ca)
    secrets = {
        "ca-cert": ca.cert_pem.decode(),
        "server-cert": server.cert_pem.decode(),
        "server-key": server.key_pem.decode(),
    }
    for name, content in secrets.items():
        store(name, content)

    return secrets | {"ca": ca}


def test_openbao_health():
    """OpenBao is reachable and healthy."""
    from scalo.secrets.providers.openbao import (
        OpenBaoProvider,
    )
    from scalo.secrets.types import OpenBaoConfig

    cfg = OpenBaoConfig(
        address=ADDR,
        token=TOKEN,
        skip_verify=os.environ.get("OPENBAO_SKIP_VERIFY", "").lower() in ("1", "true"),
    )
    provider = OpenBaoProvider(config=cfg)
    try:
        assert provider.health_check_sync() is True
    finally:
        # close() is async - run the coroutine or the session leaks
        result = provider.close()
        if result is not None:
            import asyncio

            asyncio.run(result)


def test_fetch_certs_from_openbao(openbao_test_secrets, tmp_path):
    """Fetch test certs from real OpenBao via full external PKI flow."""
    from lib.pki import fetch_external_pki

    pki = tmp_path / "pki"
    pki.mkdir()
    (pki / "issued").mkdir()
    (pki / "private").mkdir()

    result = fetch_external_pki(_config(pki))
    assert result is True

    assert (pki / "ca.crt").read_text() == openbao_test_secrets["ca-cert"]
    cert = (pki / "issued" / "server.crt").read_text()
    assert cert == openbao_test_secrets["server-cert"]
    key = (pki / "private" / "server.key").read_text()
    assert key == openbao_test_secrets["server-key"]


def test_a_refresh_takes_a_new_crl_from_openbao_and_no_older_one(
    openbao_test_secrets, store, write_crl, tmp_path
):
    """The list the CA publishes reaches disk, and never goes back."""
    from lib.pki import fetch_external_pki, refetch_external_crl, revoked_serials

    pki = tmp_path / "pki"
    pki.mkdir()

    def publish(number, revoked=()):
        crl = tmp_path / f"crl-{number}.pem"
        expiry = datetime.now(UTC) + timedelta(days=1)
        ca = openbao_test_secrets["ca"]
        write_crl(crl, expiry, issuer=ca, number=number, revoked=revoked)
        store("crl", crl.read_text())
        return crl.read_bytes()

    first = publish(1)
    cfg = _config(pki, secrets_crl_path=f"{SECRET_BASE}/crl")
    assert fetch_external_pki(cfg)
    assert (pki / "crl.pem").read_bytes().strip() == first.strip()

    second = publish(2, revoked=[4242])
    assert refetch_external_crl(cfg)
    assert (pki / "crl.pem").read_bytes().strip() == second.strip()
    assert [serial for _, serial in revoked_serials(pki) or ()] == [4242]

    publish(1)
    assert not refetch_external_crl(cfg)
    assert (pki / "crl.pem").read_bytes().strip() == second.strip()
