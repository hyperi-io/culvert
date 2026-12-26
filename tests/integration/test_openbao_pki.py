#  Project:      culvert
#  File:         test_openbao_pki.py
#  Purpose:      Integration test: fetch PKI certs from real OpenBao
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""
Integration test: fetch PKI certs from real OpenBao.

Requires OPENBAO_ADDR and OPENBAO_TOKEN environment variables.
Skipped if not set (CI without infra access).

To run manually, with OPENBAO_ADDR and OPENBAO_TOKEN exported:
    pytest tests/integration/test_openbao_pki.py -v
"""

import json
import os
import ssl
import urllib.request
from datetime import UTC, datetime, timedelta

import pytest

pytestmark = pytest.mark.skipif(
    not os.environ.get("OPENBAO_ADDR"),
    reason="OPENBAO_ADDR not set - no OpenBao access",
)

SECRET_BASE = "secret/data/culvert-test"
SECRET_NAMES = ("ca-cert", "server-cert", "server-key", "crl")


def _bao_request(method: str, path: str, data: dict | None = None):
    """Make an HTTP request to OpenBao."""
    addr = os.environ["OPENBAO_ADDR"].rstrip("/")
    token = os.environ.get("OPENBAO_TOKEN", "")
    headers = {
        "X-Vault-Token": token,
        "Content-Type": "application/json",
    }

    url = f"{addr}/v1/{path}"
    body = json.dumps(data).encode() if data else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)

    ctx = ssl.create_default_context()
    skip = os.environ.get("OPENBAO_SKIP_VERIFY", "").lower()
    if skip in ("1", "true"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    return urllib.request.urlopen(req, timeout=10, context=ctx)


def _store(name: str, content: str) -> None:
    _bao_request("POST", f"{SECRET_BASE}/{name}", {"data": {"value": content}})


def _config(pki, **extra):
    from lib.config import Config

    return Config(
        pki_mode="external",
        pki_dir=pki,
        secrets_provider="openbao",
        secrets_openbao_address=os.environ["OPENBAO_ADDR"],
        secrets_openbao_auth_method="token",
        secrets_openbao_token=os.environ.get("OPENBAO_TOKEN", ""),
        secrets_ca_cert_path=f"{SECRET_BASE}/ca-cert",
        secrets_server_cert_path=f"{SECRET_BASE}/server-cert",
        secrets_server_key_path=f"{SECRET_BASE}/server-key",
        **extra,
    )


@pytest.fixture
def openbao_test_secrets(issue_cert):
    """Store a real CA, server certificate and key in OpenBao, then clean up.

    Real material, because the fetch accepts only a server certificate that
    verifies against the CA and matches the key.
    """
    ca = issue_cert("culvert-integration-ca", is_ca=True)
    server = issue_cert("culvert-integration-server", issuer=ca)
    secrets = dict(
        zip(
            SECRET_NAMES,
            (pem.decode() for pem in (ca.cert_pem, server.cert_pem, server.key_pem)),
            strict=False,
        )
    )
    for name, content in secrets.items():
        _store(name, content)

    yield secrets | {"ca": ca}

    # Cleanup
    for name in SECRET_NAMES:
        try:
            _bao_request("DELETE", f"{SECRET_BASE}/{name}")
        except Exception:
            pass


def test_openbao_health():
    """OpenBao is reachable and healthy."""
    from scalo.secrets.providers.openbao import (
        OpenBaoProvider,
    )
    from scalo.secrets.types import OpenBaoConfig

    cfg = OpenBaoConfig(
        address=os.environ["OPENBAO_ADDR"],
        token=os.environ.get("OPENBAO_TOKEN"),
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
    openbao_test_secrets, write_crl, tmp_path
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
        _store("crl", crl.read_text())
        return crl.read_bytes()

    first = publish(1)
    cfg = _config(pki, secrets_crl_path=f"{SECRET_BASE}/crl")
    assert fetch_external_pki(cfg)
    assert (pki / "crl.pem").read_bytes().strip() == first.strip()

    second = publish(2, revoked=[4242])
    assert refetch_external_crl(cfg)
    assert (pki / "crl.pem").read_bytes().strip() == second.strip()
    assert revoked_serials(pki) == {"1092"}

    publish(1)
    assert not refetch_external_crl(cfg)
    assert (pki / "crl.pem").read_bytes().strip() == second.strip()
