#  Project:      culvert
#  File:         pki.py
#  Purpose:      PKI initialisation: local Easy-RSA and external PKI support
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""PKI management for culvert.

Supports two modes:
- local: Easy-RSA managed PKI (default)
- external: Fetches certs from FileProvider, OpenBaoProvider, or AWSProvider
  via scalo. Local files are the SSOT, and remote providers are the
  update mechanism.
"""

import math
import os
import random
import re
import stat
import subprocess
import sys
import tempfile
import time as _time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from scalo.backoff import Backoff
from scalo.logger import logger

from lib.config import NO_CRL
from lib.process import exclusive_lock, read_or_none, run, write_file_atomic

# Easy-RSA is not on PATH, so it is run from its install directory.
EASYRSA_DIR = Path("/usr/share/easy-rsa")

# Signs every request, certificate and CRL. SHA-384 matches P-384, the default key.
EASYRSA_DIGEST = "sha384"


def easyrsa_env(pki_dir) -> dict[str, str]:
    """Return the Easy-RSA settings every call shares."""
    return {
        "EASYRSA": str(EASYRSA_DIR),
        "EASYRSA_PKI": str(pki_dir),
        "EASYRSA_BATCH": "1",
        "EASYRSA_DIGEST": EASYRSA_DIGEST,
    }


def easyrsa_algorithm_env(key_type: str, key_size: str) -> dict[str, str]:
    """Return the Easy-RSA settings for the key the PKI issues.

    Without them it falls back to RSA, whatever the CA uses.
    """
    if key_type == "ec":
        return {"EASYRSA_ALGO": "ec", "EASYRSA_CURVE": key_size}
    return {"EASYRSA_ALGO": "rsa", "EASYRSA_KEY_SIZE": key_size}


def easyrsa(
    pki_dir: Path,
    *args: str,
    env: dict[str, str] | None = None,
    check: bool = True,
    capture: bool = True,
) -> subprocess.CompletedProcess:
    """Run one Easy-RSA command, never two at once on a PKI.

    The server's CRL refresh and revoke-client run in separate processes and
    rewrite the same index and CRL.
    """
    with exclusive_lock(Path(pki_dir) / "easyrsa.lock"):
        return run(
            ["./easyrsa", *args],
            check=check,
            capture=capture,
            cwd=EASYRSA_DIR,
            env={**os.environ, **easyrsa_env(pki_dir), **(env or {})},
        )


def checks_crl(cfg) -> bool:
    """Return True when OpenVPN is to check client certificates against a CRL.

    Only external PKI can be without one. A configured CRL that hasn't arrived
    still counts, so OpenVPN refuses to start rather than admit a revoked client.
    """
    if cfg.pki_mode != "external" or cfg.crl_ref:
        return True
    return (cfg.pki_dir / "crl.pem").exists()


# Said wherever the waiver is, so the two never read differently.
WAIVER_KEEPS_LIST = (
    f"`{NO_CRL}` only lifts the need for a list at start. A crl.pem already in the"
    " PKI directory is still enforced and nothing renews it, so to run without one"
    " delete it and restart the container."
)


def crl_outlook(cfg) -> str:
    """Return how a list the external CA publishes reaches this server."""
    if not checks_crl(cfg):
        return "This server checks no CRL, so the certificate keeps working."
    if not cfg.crl_ref:
        then = (
            f"Then rename the CA's new list, whole and mode 0644, to"
            f" {cfg.pki_dir / 'crl.pem'}. A server that started without a list needs"
            " a restart to check one."
        )
        if cfg.secrets_crl_path:
            then = f"{WAIVER_KEEPS_LIST} {then}"
        if cfg.crl_poll_seconds <= 0 and cfg.crl_refresh_hours <= 0:
            then += (
                " Nothing here watches the file, so a live session lasts until it"
                " renegotiates."
            )
        return then
    if cfg.secrets_provider == "file" and cfg.crl_poll_seconds > 0:
        return (
            "The server reads CULVERT_SECRETS_CRL_PATH every"
            f" {cfg.crl_poll_seconds} s, and ends the session once the new list is"
            " there."
        )
    if cfg.crl_refresh_hours > 0:
        return (
            "The server fetches CULVERT_SECRETS_CRL_PATH every"
            f" {cfg.crl_refresh_hours} h. Run `update-crl` to apply the new list now."
        )
    return (
        "Nothing refreshes the CRL here (CULVERT_CRL_REFRESH_HOURS is 0), so run"
        " `update-crl` to apply the new list."
    )


def _openvpn_can_read(path: Path) -> bool:
    """Whether the user OpenVPN drops to can read path, asked as that user."""
    # The user and group every server template names.
    asked = subprocess.run(
        ["test", "-r", str(path)], user="nobody", group="nogroup", extra_groups=[]
    )
    return asked.returncode == 0


def _add_file_mode(path: Path, bits: int) -> None:
    """Add mode bits to a regular file this server owns, never through a link.

    The mode is changed on the open file, so nothing can swap the name between
    the check and the change.
    """
    # Non-blocking, so a pipe by this name can't hold the start.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        found = os.fstat(descriptor)
        if stat.S_ISREG(found.st_mode) and found.st_uid == os.geteuid():
            os.fchmod(descriptor, stat.S_IMODE(found.st_mode) | bits)
    finally:
        os.close(descriptor)


def ensure_crl_readable(cfg) -> None:
    """Make sure OpenVPN can still read the CRL after it drops privileges.

    It reads the list again at each handshake, so one it can't reach would leave
    a later revocation out. Exits when that can't be repaired.
    """
    crl = cfg.pki_dir / "crl.pem"
    if not checks_crl(cfg) or not crl.exists() or _openvpn_can_read(crl):
        return
    # Search on the directory and read on the list, and only on what this
    # server owns. An imported PKI can arrive with neither.
    try:
        directory = cfg.pki_dir.stat()
        if directory.st_uid == os.geteuid():
            cfg.pki_dir.chmod(stat.S_IMODE(directory.st_mode) | 0o011)
        _add_file_mode(crl, 0o044)
    except OSError as exc:
        logger.warning(f"Could not change a mode in {cfg.pki_dir}: {exc}")
    if _openvpn_can_read(crl):
        logger.warning(f"Changed modes in {cfg.pki_dir}, so OpenVPN can read the CRL")
        return
    logger.error(
        f"OpenVPN runs as nobody and cannot read {crl}, so a later revocation"
        " would not apply. Give nobody search permission on each directory above"
        " the file and read permission on the file."
    )
    sys.exit(1)


class CrlFetch:
    """What the provider fetches of the CRL have done, for the log and metrics."""

    def __init__(self) -> None:
        """Start with nothing fetched and nothing failed."""
        self.failures = 0
        # Failures since the last success, which spaces the retries.
        self.streak = 0
        # The last list offered to the server, taken or not.
        self.tried: bytes | None = None

    @property
    def failing(self) -> bool:
        """Whether the last fetch failed."""
        return self.streak > 0

    def record(self, ok: bool, source: str) -> None:
        """Count one fetch, logging when an outage starts and when it ends."""
        if ok:
            if self.streak:
                logger.info("CRL fetch works again")
            self.streak = 0
            return
        self.failures += 1
        self.streak += 1
        if self.streak == 1:
            logger.error(
                f"The CRL could not be fetched from the {source} provider, so a"
                " later revocation doesn't apply until a fetch succeeds"
            )


# One record a process: the start's fetch and the refresh loop both write it.
crl_fetch = CrlFetch()

# A failed fetch is tried again after about a minute, doubling to a quarter hour.
CRL_RETRY_FIRST_SECONDS = 60
CRL_RETRY_MAX_SECONDS = 900


def crl_retry_seconds(failures: int) -> float:
    """Seconds to wait after this many failed fetches in a row, jittered."""
    return Backoff(CRL_RETRY_FIRST_SECONDS, CRL_RETRY_MAX_SECONDS).delay(failures)


def crl_source(cfg) -> str:
    """Name where the CRL comes from: local, the secrets provider, or disk."""
    if cfg.pki_mode != "external":
        return "local"
    return cfg.secrets_provider if cfg.crl_ref else "disk"


def _record_start_fetch(cfg, ok: bool) -> None:
    """Record the CRL's part of the fetch a start makes, where one is configured."""
    if cfg.crl_ref:
        crl_fetch.record(ok, cfg.secrets_provider)


# ---------------------------------------------------------------------------
# Client name validation
# ---------------------------------------------------------------------------


def validate_client_name(name: str) -> bool:
    """Validate a client name contains only safe characters.

    Shared by generate-client.py and revoke-client.py: both interpolate the
    name into PKI file paths (PKI_DIR / "issued" / f"{name}.crt"), so a name
    carrying "../" or a path separator must be refused before it reaches one.
    """
    # 64 is X.509's upper bound on a CN, which the name becomes.
    return re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name) is not None


def client_tc_key_path(pki_dir: Path, client_name: str) -> Path:
    """Return where a client's tls-crypt-v2 key lives.

    Outside Easy-RSA's private/ directory, so it can never be another client's
    private key: "<alice>-tc.key" there was also the key of a client "alice-tc".
    """
    return Path(pki_dir) / "tls-crypt-v2" / f"{client_name}.key"


TC_CLIENT_KEY_BEGIN = b"-----BEGIN OpenVPN tls-crypt-v2 client key-----"


def legacy_client_tc_key_path(pki_dir: Path, client_name: str) -> Path:
    """Return where earlier releases kept a client's tls-crypt-v2 key."""
    return Path(pki_dir) / "private" / f"{client_name}-tc.key"


def is_tc_client_key(path: Path) -> bool:
    """Return whether path holds a tls-crypt-v2 client key.

    Under private/ a "<name>-tc.key" may instead be the private key of a client
    named "<name>-tc", so the PEM header decides.
    """
    try:
        with path.open("rb") as handle:
            return TC_CLIENT_KEY_BEGIN in handle.read(256)
    except OSError:
        return False


def migrate_client_tc_keys(pki_dir: Path) -> None:
    """Move each client's key from private/<name>-tc.key to tls-crypt-v2/<name>.key.

    Without the move the key is minted again, which changes the client's
    .ovpn. A key already at the new path, and any file that is not a
    tls-crypt-v2 client key, stays where it is. The move keeps the bytes and
    the mode, so running it again does nothing.
    """
    private = Path(pki_dir) / "private"
    if not private.is_dir():
        return
    for old in sorted(private.glob("*-tc.key")):
        name = old.name.removesuffix("-tc.key")
        if not validate_client_name(name) or not is_tc_client_key(old):
            continue
        new = client_tc_key_path(pki_dir, name)
        if new.exists():
            continue
        new.parent.mkdir(mode=0o700, exist_ok=True)
        os.replace(old, new)
        logger.info("Moved client tls-crypt-v2 key", client=name, path=str(new))


# ---------------------------------------------------------------------------
# PKI material validation
# ---------------------------------------------------------------------------

TC_SERVER_KEY_BEGIN = b"-----BEGIN OpenVPN tls-crypt-v2 server key-----"
TC_SERVER_KEY_END = b"-----END OpenVPN tls-crypt-v2 server key-----"


def _openssl(args: list[str], data: bytes) -> subprocess.CompletedProcess:
    """Run openssl on data from stdin, so key material never touches a file."""
    return subprocess.run(
        ["openssl", *args], input=data, capture_output=True, check=False
    )


CRL_BEGIN = b"-----BEGIN X509 CRL-----"
_CRL_BLOCK = re.compile(CRL_BEGIN + rb".*?-----END X509 CRL-----", re.DOTALL)


@dataclass(frozen=True, slots=True)
class CrlList:
    """What one CA's newest list says."""

    number: int | None
    issued: datetime
    expires: datetime | None
    revoked: frozenset[int]

    def older_than(self, other: CrlList) -> bool:
        """CRL numbers decide where both lists carry one, issue times otherwise."""
        if self.number is not None and other.number is not None:
            if self.number != other.number:
                return self.number < other.number
        return self.issued < other.issued

    def merged(self, other: CrlList) -> CrlList:
        """Return the newer of two lists, or both in one where neither is."""
        if self.older_than(other):
            return other
        if other.older_than(self):
            return self
        due = [each for each in (self.expires, other.expires) if each]
        return replace(
            self, revoked=self.revoked | other.revoked, expires=min(due, default=None)
        )


# The newest list of each CA in a CRL file, by issuer name and the CA certificate's
# SHA-256 fingerprint. A CA renewed under one name has a list for each key.
type CrlTable = dict[tuple[x509.Name, str], CrlList]


def _crl_number(crl: x509.CertificateRevocationList) -> int | None:
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return None


def read_crls(crl: bytes, ca_file: Path) -> tuple[CrlTable, list[str]]:
    """Read a CRL file against the CAs in ca_file.

    Returns:
        The newest list of each of our CAs, and the issuers left out because
        ca_file doesn't hold them.

    Raises:
        ValueError: OpenVPN would read no list from the file, a list in a CA's
            name isn't signed by it, or no list is from our CAs.

    """
    # OpenVPN reads PEM only, and nothing from a file with a list cut short.
    blocks = _CRL_BLOCK.findall(crl)
    if not blocks or len(blocks) != crl.count(CRL_BEGIN):
        raise ValueError(
            "the file is not a whole PEM CRL, so OpenVPN reads no list from it"
        )
    unsigned = "the CRL is not a CRL signed by the CA"
    try:
        authorities = x509.load_pem_x509_certificates(ca_file.read_bytes())
        lists = [x509.load_pem_x509_crl(block) for block in blocks]
    except (OSError, ValueError) as exc:
        raise ValueError(unsigned) from exc

    table: CrlTable = {}
    strangers = []
    for each in lists:
        namesakes = [ca for ca in authorities if ca.subject == each.issuer]
        if not namesakes:
            strangers.append(each.issuer.rfc4514_string())
            continue
        # A CA's key signs. The stubs also allow key kinds that cannot.
        signers = [
            ca
            for ca in namesakes
            if each.is_signature_valid(ca.public_key())  # ty: ignore[invalid-argument-type]
        ]
        if not signers:
            raise ValueError(unsigned)
        read = CrlList(
            number=_crl_number(each),
            issued=each.last_update_utc,
            expires=each.next_update_utc,
            revoked=frozenset(entry.serial_number for entry in each),
        )
        # Two certificates can hold one key, and the list is then both CAs'.
        for ca in signers:
            key = (each.issuer, ca.fingerprint(hashes.SHA256()).hex())
            table[key] = table[key].merged(read) if key in table else read
    if not table:
        raise ValueError(unsigned)
    return table, strangers


def check_crls(crl: bytes, ca_file: Path) -> tuple[CrlTable, str | None]:
    """Return crl as a table, or why it cannot be used with the CA in ca_file."""
    try:
        table, strangers = read_crls(crl, ca_file)
    except ValueError as exc:
        return {}, str(exc)
    for issuer in strangers:
        logger.warning(f"Ignoring a CRL from {issuer}, which is not in ca.crt")
    return table, None


def crl_problem(crl: bytes, ca_file: Path) -> str | None:
    """Return why crl cannot be used with the CA in ca_file, or None."""
    return check_crls(crl, ca_file)[1]


def load_crls(pki_dir: Path) -> CrlTable:
    """Return the server's CRL as a table, empty when there is no usable one."""
    crl = read_or_none(Path(pki_dir) / "crl.pem")
    if crl is None:
        return {}
    try:
        return read_crls(crl, Path(pki_dir) / "ca.crt")[0]
    except ValueError:
        return {}


def crl_rollback(new: CrlTable, held: CrlTable) -> str | None:
    """Return why new is a step back from held, or None."""
    for key, had in held.items():
        now = new.get(key)
        if now is None:
            name = key[0].rfc4514_string()
            return f"it has no list from {name}, which the one in use does"
        if now.older_than(had):
            return "it is older than the CRL in use"
        # Two lists with the same marks can't be ordered, so none may be lost.
        if not had.older_than(now) and had.revoked - now.revoked:
            return "it drops a revocation and is no newer than the CRL in use"
    return None


def crl_refusal(cfg, crl: bytes) -> str | None:
    """Return why crl must not replace the server's list, or None."""
    new, problem = check_crls(crl, cfg.pki_dir / "ca.crt")
    if problem:
        return problem
    # A held list this CA didn't sign reads as empty: it says nothing of ours.
    if back := crl_rollback(new, load_crls(cfg.pki_dir)):
        return (
            f"{back}. Get a current list from the CA. Taking this one admits again"
            " every client revoked since it was issued: delete"
            f" {cfg.pki_dir / 'crl.pem'} and run update-crl"
        )
    return None


def install_crl(cfg, crl: bytes) -> str | None:
    """Write crl as the server's list, or return why it must not replace it."""
    crl_fetch.tried = crl
    # Held from the read to the write, so two fetches can't put an older list back.
    with exclusive_lock(cfg.pki_dir / "crl.lock"):
        if refusal := crl_refusal(cfg, crl):
            return refusal
        write_file_atomic(cfg.pki_dir / "crl.pem", crl, 0o644)
    return None


def pki_set_problems(
    ca: bytes,
    cert: bytes,
    key: bytes,
    crl: bytes | None = None,
    tc_key: bytes | None = None,
) -> list[str]:
    """Return what stops this material serving as one server's PKI, empty if none.

    Each file parsing is not enough: a key from another server, or a certificate
    from another CA, passes that and fails every client handshake. The server
    certificate is also checked for expiry, by the chain verification.
    """
    problems = []
    if _openssl(["x509", "-noout"], ca).returncode != 0:
        return ["the CA certificate is not an X.509 certificate"]

    cert_public = _openssl(["x509", "-noout", "-pubkey"], cert)
    key_public = _openssl(["pkey", "-pubout"], key)
    if cert_public.returncode != 0:
        problems.append("the server certificate is not an X.509 certificate")
    if key_public.returncode != 0:
        problems.append("the server private key is not a private key")
    elif cert_public.returncode == 0 and cert_public.stdout != key_public.stdout:
        problems.append("the server private key does not match the server certificate")

    with tempfile.TemporaryDirectory() as tmp:
        ca_file = Path(tmp) / "ca.crt"
        ca_file.write_bytes(ca)
        if cert_public.returncode == 0:
            verify = _openssl(["verify", "-CAfile", str(ca_file)], cert)
            if verify.returncode != 0:
                detail = verify.stderr.decode("utf-8", "replace").strip()
                problems.append(f"the server certificate does not verify: {detail}")
        if crl is not None and (problem := crl_problem(crl, ca_file)):
            problems.append(problem)

    if tc_key is not None and not (
        TC_SERVER_KEY_BEGIN in tc_key and TC_SERVER_KEY_END in tc_key
    ):
        problems.append(
            "the tls-crypt-v2 key is not an OpenVPN tls-crypt-v2 server key"
        )
    return problems


# ---------------------------------------------------------------------------
# Provider factory
# ---------------------------------------------------------------------------


def create_manager(cfg):
    """Build a scalo SecretsManager for the configured PKI backend.

    Uses SecretsManager.from_config (the documented construction path)
    rather than hand-built provider classes. The disk cache stays
    DISABLED: it would write a second copy of the server key outside the
    PKI dir. Caller must run the (async) manager.close() coroutine.
    """
    provider_name = cfg.secrets_provider

    if provider_name not in ("file", "openbao", "aws"):
        logger.error(
            f"Unknown secrets provider: '{provider_name}'."
            " Valid options: file, openbao, aws"
        )
        sys.exit(1)

    config: dict = {"cache": {"enabled": False}}
    if provider_name == "openbao":
        config["openbao"] = {
            "address": cfg.secrets_openbao_address,
            "auth": {
                "method": cfg.secrets_openbao_auth_method or "token",
                "token": cfg.secrets_openbao_token or None,
                "role": cfg.secrets_openbao_role or None,
            },
        }
    elif provider_name == "aws":
        # An unset region is never pinned: scalo reads AWS_REGION, then the SDK profile.
        config["aws"] = {"region": cfg.secrets_aws_region}

    from scalo.secrets import SecretsManager

    return SecretsManager.from_config(config)


@contextmanager
def secrets_manager(cfg) -> Generator:
    """Yield a SecretsManager for the configured backend, closed on the way out."""
    manager = create_manager(cfg)
    try:
        yield manager
    finally:
        try:
            # close() is async - run the coroutine or aiohttp sessions leak
            import asyncio

            asyncio.run(manager.close())
        except Exception as e:
            logger.debug(f"Secrets provider close failed: {e}")


# ---------------------------------------------------------------------------
# External PKI fetch
# ---------------------------------------------------------------------------


def read_secret(manager, provider_name: str, secret_ref: str) -> bytes:
    """Return one secret's bytes.

    An OpenBao secret is a map, so the PEM or key is read from its `value` field.
    """
    field = "value" if provider_name == "openbao" else None
    return manager.get_sync(secret_ref, key=field, provider=provider_name).data


def fetch_secret(
    manager, provider_name: str, secret_ref: str, name: str
) -> bytes | None:
    """Fetch one secret's bytes, or None when the provider cannot supply it."""
    try:
        return read_secret(manager, provider_name, secret_ref)
    except Exception as e:
        logger.warning(f"Failed to fetch {name} from '{secret_ref}': {e}")
        return None


def check_provider(manager, provider_name: str, retries: int = 3) -> bool:
    """Health check the configured provider with jittered backoff."""
    for attempt in range(retries):
        try:
            if manager.health_check_sync().get(provider_name, False):
                return True
        except Exception as e:
            logger.warning(
                f"Provider health check attempt {attempt + 1}/{retries}: {e}"
            )
        if attempt < retries - 1:
            delay = 5 + random.uniform(0, 2)  # noqa: S311 - retry jitter, not a secret
            _time.sleep(delay)
    return False


def fetch_external_pki(cfg) -> bool:
    """Fetch PKI material from external provider.

    Returns True if all required certs were successfully fetched.
    Returns False if the provider is unreachable or secrets are missing
    (caller should fall back to local files).
    """
    logger.info(f"Fetching PKI from external provider: {cfg.secrets_provider}")

    provider_name = cfg.secrets_provider
    with secrets_manager(cfg) as manager:
        if not check_provider(manager, provider_name):
            logger.warning(f"Provider '{provider_name}' is unreachable")
            _record_start_fetch(cfg, False)
            return False

        wanted = {
            "CA certificate": (cfg.secrets_ca_cert_path, "ca.crt", 0o644),
            "server certificate": (
                cfg.secrets_server_cert_path,
                "issued/server.crt",
                0o644,
            ),
            "server private key": (
                cfg.secrets_server_key_path,
                "private/server.key",
                0o600,
            ),
        }
        if cfg.crl_ref:
            wanted["CRL"] = (cfg.crl_ref, "crl.pem", 0o644)
        else:
            logger.info("  CRL: not configured")
        # The tls-crypt-v2 server key. Optional, and minted locally when the
        # provider does not carry one - but then every server has a different
        # key, and a client config only works against the server that issued it.
        # Supply it here to run more than one server behind one address.
        if cfg.secrets_tc_key_path:
            wanted["tls-crypt-v2 server key"] = (
                cfg.secrets_tc_key_path,
                "tc.key",
                0o600,
            )
        else:
            logger.info("  tls-crypt-v2 key: not configured (minted locally)")

        fetched = {
            name: fetch_secret(manager, provider_name, ref, name)
            for name, (ref, _, _) in wanted.items()
        }
        # Required once configured, the shared tls-crypt-v2 key included. Asking
        # for a shared key and silently getting a locally minted one is worse
        # than not asking: the install comes up healthy and rejects clients at
        # random, which is the exact failure the setting exists to prevent.
        missing = [
            name for name, data in fetched.items() if data is None and name != "CRL"
        ]
        if missing:
            logger.error(
                f"Not writing any fetched PKI material: missing {', '.join(missing)}"
            )
            _record_start_fetch(cfg, False)
            return False
        if "CRL" in fetched and fetched["CRL"] is None:
            logger.warning("CRL could not be fetched, keeping the one on disk")
        material = {name: data for name, data in fetched.items() if data is not None}

        problems = pki_set_problems(
            material["CA certificate"],
            material["server certificate"],
            material["server private key"],
            crl=material.get("CRL"),
            tc_key=material.get("tls-crypt-v2 server key"),
        )
        if problems:
            for problem in problems:
                logger.error(f"Fetched PKI rejected: {problem}")
            logger.error(
                "Not writing any fetched PKI material, keeping what is on disk"
            )
            # A list the poll would reject too is marked tried, so it counts once.
            crl = material.get("CRL")
            if crl is not None and crl_refusal(cfg, crl):
                crl_fetch.tried = crl
            _record_start_fetch(cfg, False)
            return False

        # Only a set that passed together is written, so the files on disk are
        # never one server's certificate beside another's key.
        crl_written = False
        for name, data in material.items():
            _, relative, perms = wanted[name]
            dest = cfg.pki_dir / relative
            dest.parent.mkdir(parents=True, exist_ok=True)
            if name != "CRL":
                write_file_atomic(dest, data, perms)
            # The CA is written first, so the list is checked against it.
            elif refusal := install_crl(cfg, data):
                logger.error(
                    f"Fetched CRL not written, keeping the one on disk: {refusal}"
                )
                continue
            else:
                crl_written = True
            logger.info(f"  {name}: written to {dest}")
        _record_start_fetch(cfg, crl_written)
        return True


# ---------------------------------------------------------------------------
# PKI initialisation
# ---------------------------------------------------------------------------


def init_pki(cfg) -> None:
    """Initialize PKI based on mode.

    Local mode: Easy-RSA generates certs if not present.
    External mode: Tries to fetch from provider, falls back to
    local files if provider is unreachable.
    """
    logger.info(f"Initializing PKI (mode: {cfg.pki_mode})...")

    if cfg.pki_mode == "external":
        # Ensure directory structure exists
        cfg.pki_dir.mkdir(parents=True, exist_ok=True)
        (cfg.pki_dir / "issued").mkdir(exist_ok=True)
        (cfg.pki_dir / "private").mkdir(exist_ok=True)

        # Try to fetch from remote provider
        fetched = fetch_external_pki(cfg)

        # Check if local files exist (freshly fetched or cached)
        ca_crt = cfg.pki_dir / "ca.crt"
        server_crt = cfg.pki_dir / "issued" / "server.crt"
        server_key = cfg.pki_dir / "private" / "server.key"

        if ca_crt.exists() and server_crt.exists() and server_key.exists():
            if not fetched:
                logger.warning("Provider unavailable - using cached local certs")
            else:
                logger.info("External PKI certs synced successfully")
        else:
            logger.error(
                "No PKI material available -"
                " provider failed and no local certs cached."
                " Ensure the provider is reachable or mount"
                " certs to the PKI directory."
            )
            sys.exit(1)

        if not checks_crl(cfg):
            if not cfg.secrets_crl_path:
                logger.error(
                    "External PKI needs a CRL. Set CULVERT_SECRETS_CRL_PATH to the"
                    f" CA's list, or put it at {cfg.pki_dir / 'crl.pem'}. To start"
                    f" without one, set it to {NO_CRL}: revoked certificates then"
                    " keep working."
                )
                sys.exit(1)
            logger.warning(
                f"CULVERT_SECRETS_CRL_PATH is {NO_CRL} and there is no CRL, so"
                " revoked certificates keep working"
            )

        # A list another CA signed would leave this CA's revocations unenforced.
        crl_pem = cfg.pki_dir / "crl.pem"
        if crl_pem.is_file():
            held = read_or_none(crl_pem)
            problem = "it can't be read" if held is None else crl_problem(held, ca_crt)
            if problem:
                logger.error(
                    f"Cannot start on {crl_pem}: {problem}. Put this CA's list there,"
                    " or delete the file if this CA publishes none."
                )
                sys.exit(1)

        # Mint a tls-crypt-v2 key only when none is configured. A locally minted
        # key is fine for a single server and wrong for several: a client's key
        # derives from it, so siblings reject each other's clients.
        tc_key = cfg.pki_dir / "tc.key"
        if not tc_key.exists():
            if cfg.secrets_tc_key_path:
                logger.error(
                    "CULVERT_SECRETS_TC_KEY_PATH is set, but the shared"
                    f" tls-crypt-v2 key could not be fetched from"
                    f" '{cfg.secrets_tc_key_path}' and none is cached. Refusing to"
                    " mint a local one - siblings would reject each other's clients."
                )
                sys.exit(1)
            generate_tc_key(cfg.pki_dir)
        return

    # Local mode: check if already initialized
    ca_crt = cfg.pki_dir / "ca.crt"
    server_crt = cfg.pki_dir / "issued" / "server.crt"
    tc_key = cfg.pki_dir / "tc.key"

    if ca_crt.exists() and server_crt.exists() and tc_key.exists():
        logger.info("Local PKI already initialized, skipping...")
        return

    # Local PKI with Easy-RSA
    init_pki_local(cfg)


def write_openvpn_key(path: Path, *options: str, capture: bool = False) -> None:
    """Have openvpn make a key, and put it at path whole or not at all.

    The options end where openvpn takes the file to write.
    """
    with tempfile.TemporaryDirectory(dir=path.parent, prefix=".genkey-") as scratch:
        made = Path(scratch) / path.name
        run(["openvpn", *options, str(made)], capture=capture)
        write_file_atomic(path, made.read_bytes(), 0o600)


def generate_tc_key(pki_dir: Path) -> None:
    """Generate tls-crypt-v2 server key."""
    write_openvpn_key(pki_dir / "tc.key", "--genkey", "tls-crypt-v2-server")
    logger.info("tls-crypt-v2 key generated")


def init_pki_local(cfg) -> None:
    """Initialize local PKI with Easy-RSA."""
    logger.info("Initializing local Easy-RSA PKI...")

    if not EASYRSA_DIR.exists():
        logger.error(f"Easy-RSA not found at {EASYRSA_DIR}")
        sys.exit(1)

    # build-ca replaces a ca.crt that has no ca.key beside it, and gen-req in batch
    # mode overwrites a server key.
    names = ("ca.crt", "private/ca.key", "private/server.key")
    held = [str(cfg.pki_dir / n) for n in names if (cfg.pki_dir / n).exists()]
    if held:
        logger.error(
            f"The local PKI is incomplete and still holds {', '.join(held)}, so no"
            " new one is built over it. Restore the missing files from a backup,"
            " or move those away to start a new CA that every client needs a new"
            " config for."
        )
        sys.exit(1)

    env = {
        **easyrsa_algorithm_env(cfg.key_type, cfg.key_size),
        "EASYRSA_REQ_CN": cfg.ca_cn,
        "EASYRSA_CA_EXPIRE": str(cfg.ca_expire_days),
        "EASYRSA_CERT_EXPIRE": str(cfg.cert_expire_days),
        "EASYRSA_CRL_DAYS": str(cfg.crl_days),
    }

    # `easyrsa init-pki` is deliberately NOT run. All it creates is the three
    # directories below, and it insists on REMOVING the PKI directory first -
    # unconditionally on 3.2.x, with no opt-out. That is fatal twice over: the
    # directory is a volume mount, so the removal fails outright ("Device or
    # resource busy"), and where it could succeed it would take the CA and
    # every certificate issued from it.
    #
    # 3.1.x's spelling for a non-destructive init, `init-pki soft`, is not a
    # portable answer either: 3.2.x reads that argument as a curve name and
    # rejects it, which stops the container starting.
    #
    # Creating the directories ourselves works on both.
    cfg.pki_dir.mkdir(parents=True, exist_ok=True)
    (cfg.pki_dir / "issued").mkdir(exist_ok=True)
    (cfg.pki_dir / "private").mkdir(exist_ok=True)
    (cfg.pki_dir / "reqs").mkdir(exist_ok=True)

    # Risk accepted: the CA key is stored unencrypted, because the CRL refresh
    # signs with it unattended every crl_refresh_hours. External PKI
    # (CULVERT_PKI_MODE=external) keeps the CA key off this server.
    easyrsa(cfg.pki_dir, "build-ca", "nopass", env=env, capture=False)

    # Generate server cert
    env["EASYRSA_REQ_CN"] = cfg.server_cn
    easyrsa(cfg.pki_dir, "gen-req", "server", "nopass", env=env, capture=False)
    easyrsa(cfg.pki_dir, "sign-req", "server", "server", env=env, capture=False)

    # Generate tls-crypt-v2 key
    generate_tc_key(cfg.pki_dir)

    easyrsa(cfg.pki_dir, "gen-crl", env=env, capture=False)

    for key in (cfg.pki_dir / "private").glob("*.key"):
        key.chmod(0o600)
    (cfg.pki_dir / "ca.crt").chmod(0o644)
    (cfg.pki_dir / "crl.pem").chmod(0o644)

    logger.info("Local PKI initialized successfully")
    logger.info(f"  CA: {cfg.ca_cn}")
    logger.info(f"  Server: {cfg.server_cn}")
    logger.info(f"  Algorithm: {cfg.key_type} ({cfg.key_size})")


# A failed refresh becomes an outage only when nextUpdate passes. Below this
# much remaining life, report it at error.
CRL_EXPIRY_ALARM_SECONDS = 7 * 24 * 3600


def crl_next_update_time(pki_dir) -> datetime | None:
    """Return the earliest nextUpdate among our CAs' lists, or None with none."""
    due = [each.expires for each in load_crls(pki_dir).values() if each.expires]
    return min(due, default=None)


def crl_seconds_until_expiry(pki_dir) -> float | None:
    """Seconds until the CRL's nextUpdate, negative once it has passed.

    None when there is no usable CRL.
    """
    expiry = crl_next_update_time(pki_dir)
    if expiry is None:
        return None
    return (expiry - datetime.now(UTC)).total_seconds()


def revoked_serials(pki_dir) -> frozenset[tuple[str, int]] | None:
    """Return each revocation as the issuing CA's SHA-256 fingerprint and serial.

    Two CAs can give out one serial number, so it takes both to name a
    certificate. None with no usable CRL, which is not a list that revokes
    nothing.
    """
    table = load_crls(pki_dir)
    if not table:
        return None
    return frozenset(
        (fingerprint, serial)
        for (_, fingerprint), listed in table.items()
        for serial in listed.revoked
    )


def log_crl_expiry(cfg) -> float | None:
    """Log how much CRL life is left, at a severity that matches the margin."""
    remaining = crl_seconds_until_expiry(cfg.pki_dir)
    if remaining is None:
        return None

    days = round(remaining / 86400, 1)
    if remaining <= 0:
        logger.error(
            "CRL has expired - OpenVPN is refusing every client, including"
            " valid ones. Refresh it with `update-crl`.",
            days_since_expiry=abs(days),
        )
    elif remaining <= CRL_EXPIRY_ALARM_SECONDS:
        logger.error(
            "CRL expires soon - every client is refused once it does",
            days_remaining=days,
        )
    else:
        logger.info("CRL is current", days_remaining=days)
    return remaining


def regenerate_local_crl(cfg) -> bool:
    """Regenerate the CRL from the local CA. True when it was rewritten.

    Shared by the server's refresh loop, update-crl and revoke-client. Reads
    cfg.pki_dir and cfg.crl_days.
    """
    # Passed on every run: a process that did not initialise the PKI has no
    # EASYRSA_CRL_DAYS, and Easy-RSA then falls back to its own 180 days.
    env = {"EASYRSA_CRL_DAYS": str(cfg.crl_days)}
    result = easyrsa(cfg.pki_dir, "gen-crl", env=env, check=False)
    if result.returncode == 0:
        # gen-crl creates a missing crl.pem as 0600, which OpenVPN cannot read
        # once it has dropped to nobody.
        (Path(cfg.pki_dir) / "crl.pem").chmod(0o644)
        return True
    # Local regeneration reaches nothing off-box, so a failure is a defect
    # rather than a transient.
    # In the message, not a field: the console log format does not show fields.
    logger.error(f"CRL regeneration failed: {(result.stderr or '').strip()}")
    return False


def refetch_external_crl(cfg) -> bool:
    """Re-fetch the CRL from the secrets provider. True when it was rewritten.

    External PKI has no CA key here, so there is nothing to regenerate - the
    authority that revokes is upstream. Re-fetching is what picks a revocation
    up. Without it the CRL is whatever was fetched at startup and a certificate
    revoked upstream keeps working until the container restarts.
    """
    with secrets_manager(cfg) as manager:
        if not check_provider(manager, cfg.secrets_provider, retries=2):
            logger.warning(
                f"Provider '{cfg.secrets_provider}' unreachable, keeping the"
                " CRL already on disk"
            )
            return False
        crl = fetch_secret(manager, cfg.secrets_provider, cfg.crl_ref, "CRL")
        if crl is None:
            return False
        # A list another CA signed makes OpenVPN refuse every client, and an
        # older one admits clients revoked since.
        if refusal := install_crl(cfg, crl):
            # At error once an outage, which the record then counts.
            log = logger.warning if crl_fetch.failing else logger.error
            log(f"Fetched CRL rejected, keeping the one on disk: {refusal}")
            return False
        return True


def crl_refresher(cfg):
    """How to refresh the CRL for this PKI mode, or None when it cannot be.

    Local PKI regenerates from its own CA. External PKI re-fetches from the
    provider, because the CA key is not here, and without a refresher an
    upstream revocation takes effect only on a restart.

    Returns (callable, description) or None.
    """
    if cfg.pki_mode != "external":
        return regenerate_local_crl, "regenerated from the local CA"
    if not cfg.crl_ref:
        return None
    return refetch_external_crl, "re-fetched from the secrets provider"


class ServedCrl:
    """Say when the crl.pem OpenVPN reads turns into one it shouldn't use."""

    def __init__(self, cfg) -> None:
        """Start from the list the server started on."""
        self.path = cfg.pki_dir / "crl.pem"
        self.ca_file = cfg.pki_dir / "ca.crt"
        self.seen = self._state()
        self.pki_dir = cfg.pki_dir
        # The newest list served so far, which only ever moves forward.
        self.good = load_crls(cfg.pki_dir)
        self.wrong = False

    def _state(self) -> tuple:
        """Return the file's bytes, mode and owner, or Nones with no file."""
        try:
            held = self.path.stat()
        except OSError:
            return (None, None, None)
        return (read_or_none(self.path), held.st_mode, held.st_uid)

    def _fault(self, served: bytes | None) -> str | None:
        """Return what is wrong with the list now served, or None."""
        if served is None:
            return (
                f"{self.path} is gone or can't be read. OpenVPN keeps the last list"
                " it loaded until it restarts."
            )
        table, problem = check_crls(served, self.ca_file)
        if problem:
            return f"{self.path}: {problem}. Put a good list there."
        if back := crl_rollback(table, self.good):
            return f"{self.path}: {back}, so clients revoked since are admitted"
        self.good = table
        # Only root can ask the question as another user.
        if os.geteuid() == 0 and not _openvpn_can_read(self.path):
            return f"{self.path}: the user OpenVPN runs as can't read it"
        return None

    def look(self) -> None:
        """Check the file again, when anything about it has changed."""
        state = self._state()
        if state == self.seen:
            return
        if fault := self._fault(state[0]):
            logger.error(fault)
        elif self.wrong:
            logger.info(f"{self.path} is a good CRL again")
        self.wrong = fault is not None
        # Last, so a look that raised is made again.
        self.seen = state


def start_crl_refresh(
    cfg, proc_manager, interval_hours: float = 24, poll_seconds: float = 0
) -> None:
    """Keep the CRL current and the live sessions checked, in the background.

    Runs when either interval is above 0.

    Args:
        cfg: The server's Config.
        proc_manager: Asked at each look to end the revoked sessions.
        interval_hours: Time between refreshes, 0 for none.
        poll_seconds: Time between looks, at the live sessions and at a mounted
            CRL file, which is refreshed as soon as it changes. 0 looks only
            every interval_hours.

    """
    import threading

    refresher = crl_refresher(cfg)
    if refresher is None:
        # No refresher with a path set means the path is the waiver.
        waived = bool(cfg.secrets_crl_path)
        if not checks_crl(cfg):
            # The start has already said what the waiver costs.
            if not waived:
                logger.warning(
                    "External PKI with no CULVERT_SECRETS_CRL_PATH, so revocations"
                    " made at the external CA cannot be picked up. Configure it, or"
                    " restart the server to load a new CRL."
                )
            return
        why = (
            f"CULVERT_SECRETS_CRL_PATH is {NO_CRL}"
            if waived
            else "External PKI with no CULVERT_SECRETS_CRL_PATH"
        )
        logger.warning(
            f"{why}, so no CRL is fetched."
            " Live sessions are checked against crl.pem as it is on disk."
        )
    if interval_hours <= 0 and poll_seconds <= 0:
        return
    refresh, how = refresher or (None, "read from disk")

    from_provider = refresh is not None and cfg.pki_mode == "external"
    polling = from_provider and poll_seconds > 0 and cfg.secrets_provider == "file"
    # A failed fetch is tried again long before the next scheduled one. A polled
    # file has its own retry below.
    retries = from_provider and not polling and interval_hours > 0

    def refresh_once() -> bool:
        """Refresh the CRL, and return False when it could not be applied."""
        if refresh is None:
            return True
        logger.info("Refreshing CRL...")
        done = False
        try:
            done = refresh(cfg)
        except Exception as e:
            # A provider outage is logged once at error, by its record.
            log = logger.warning if from_provider else logger.error
            log(f"CRL refresh error: {e}")
        if from_provider:
            crl_fetch.record(done, cfg.secrets_provider)
        if done:
            logger.info("CRL refreshed successfully")
        else:
            logger.warning("CRL was not updated, so the one on disk stands")
        return done

    interval_seconds = interval_hours * 3600 if interval_hours > 0 else math.inf
    step = interval_seconds
    if poll_seconds > 0:
        step = min(poll_seconds, interval_seconds)

    def next_retry() -> float:
        wait = min(crl_retry_seconds(crl_fetch.streak), interval_seconds)
        return _time.monotonic() + wait

    def refresh_loop():
        # Compared with the last file tried, which may be the start's, so a
        # rejected CRL is logged and counted once.
        tried = crl_fetch.tried
        if tried is None:
            tried = read_or_none(cfg.pki_dir / "crl.pem")
        retry = False
        # Whether the polled file could not be read at the last look. A start
        # that found none has already counted the outage.
        unread = polling and crl_fetch.failing and crl_fetch.tried is None
        served = ServedCrl(cfg) if cfg.pki_mode == "external" else None
        due = _time.monotonic() + interval_seconds
        if retries and crl_fetch.failing:
            due = next_retry()
        # When the CRL's expiry was last logged.
        said = _time.monotonic()
        while True:
            _time.sleep(max(min(step, due - _time.monotonic()), 0))
            if proc_manager.shutdown_requested:
                break
            # A check that raises must not end the thread and the ones after it.
            try:
                found = None
                changed = False
                if polling:
                    found = read_or_none(Path(cfg.crl_ref))
                    if found is None:
                        # Once an outage: every look would bury the log.
                        if not unread:
                            logger.warning(f"The CRL at {cfg.crl_ref} cannot be read")
                            crl_fetch.record(False, cfg.secrets_provider)
                        unread = True
                    else:
                        # One that is back is fetched even when nothing in it moved.
                        changed = unread or found != tried
                        unread = False
                if changed or retry or _time.monotonic() >= due:
                    due = _time.monotonic() + interval_seconds
                    # A file that can't be read was counted when it went.
                    done = False if unread else refresh_once()
                    if retries and not done:
                        due = next_retry()
                    # A good CRL that did not land is tried at the next poll, and
                    # a bad one waits for the file to change.
                    retry = bool(
                        found is not None and not done and not crl_refusal(cfg, found)
                    )
                    # Only once the work is done, so a look that raised runs again.
                    tried = tried if found is None else found
                    # A failing refresh is an outage once nextUpdate passes, so
                    # through one it is said at the scheduled pace, not each retry.
                    waited = _time.monotonic() - said
                    if done or crl_fetch.streak <= 1 or waited >= interval_seconds:
                        said = _time.monotonic()
                        log_crl_expiry(cfg)
                if served:
                    served.look()
            except Exception as e:
                logger.error(f"CRL check error: {e}")
            # At every look, so a session that outlived a refresh is found.
            # OpenVPN re-reads the CRL at each handshake itself.
            if proc_manager.end_revoked:
                try:
                    proc_manager.end_revoked()
                except Exception as e:
                    logger.error(f"Revocation check error: {e}")

    thread = threading.Thread(target=refresh_loop, daemon=True)
    thread.start()
    logger.info(
        f"CRL checks enabled, {how}",
        interval_hours=interval_hours,
        poll_seconds=poll_seconds,
    )
    # The loop sleeps before its first pass, so without this a CRL that is
    # already expired at startup goes unreported for a whole interval.
    log_crl_expiry(cfg)
