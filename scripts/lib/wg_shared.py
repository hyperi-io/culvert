#  Project:      culvert
#  File:         wg_shared.py
#  Purpose:      One WireGuard server key and peer list for several servers, read
#                from the secrets provider
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""A WireGuard identity shared by several servers.

The server private key and the peers file come from the external PKI secrets
provider. The last good copy of each is kept in the PKI directory, and is only
what a start uses when the provider cannot supply a usable one.
"""

import base64
import binascii
import ipaddress
import re
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from scalo.logger import logger

from lib.pki import check_provider, fetch_secret, read_secret, secrets_manager
from lib.process import read_or_none, write_file_atomic, write_secret
from lib.wireguard import (
    derive_public_key,
    peer_lifecycle_lock,
    render_server_config,
    sync_running_interface,
)

_KEY = re.compile(r"[A-Za-z0-9+/]{43}=")

# A comment that can stand as a peer's name in a log line or a metric label.
_PEER_NAME = re.compile(r"[A-Za-z0-9_.@' -]{1,64}")


class PeersFileError(ValueError):
    """The peers file is refused whole, naming the line and never its content."""


@dataclass(slots=True)
class LiveIdentity:
    """What this process's own wg0 was last given.

    Held in memory because servers sharing a PKI directory share the cache.

    Attributes:
        private_key: The server private key.
        applied: The peers file wg0 holds, or None once it has not taken one.
        failures: How many peers refreshes have failed.

    """

    private_key: str
    applied: bytes | None
    failures: int = 0


@dataclass(frozen=True, slots=True)
class Peer:
    """One `[Peer]` block of the peers file.

    Attributes:
        name: The comment line above the block, or None.
        public_key: The client's public key in canonical base64.
        address: The client's tunnel address, without the /32.

    """

    name: str | None
    public_key: str
    address: str


def _canonical_key(text: str) -> str | None:
    """Return a WireGuard key in canonical base64, or None when text is not one."""
    if not _KEY.fullmatch(text):
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except binascii.Error:
        return None
    return base64.b64encode(raw).decode("ascii")


def _peer_blocks(text: str) -> list[tuple[int, str | None, dict[str, str]]]:
    """Split a peers file into (line, name, fields) blocks, refusing other lines."""
    blocks: list[tuple[int, str | None, dict[str, str]]] = []
    comment = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            comment = None
        elif line.startswith("#"):
            comment = line[1:].strip()
        elif line == "[Peer]":
            name = comment if comment and _PEER_NAME.fullmatch(comment) else None
            blocks.append((number, name, {}))
            comment = None
        else:
            comment = None
            setting, equals, value = line.partition("=")
            setting = setting.strip()
            if not equals or setting not in ("PublicKey", "AllowedIPs"):
                raise PeersFileError(
                    f"line {number}: only comments, [Peer], PublicKey = and"
                    " AllowedIPs = are allowed"
                )
            if not blocks:
                raise PeersFileError(f"line {number}: {setting} comes before [Peer]")
            if setting in blocks[-1][2]:
                raise PeersFileError(
                    f"line {number}: a second {setting} in one [Peer] block"
                )
            blocks[-1][2][setting] = value.strip()
    return blocks


def parse_peers(data: bytes, network: str) -> list[Peer]:
    """Parse the peers file, which may only name keys and tunnel addresses.

    Args:
        data: The file's bytes.
        network: The WireGuard tunnel network every address must sit in.

    Returns:
        The peers in file order.

    Raises:
        PeersFileError: Any line or value is not one the file may carry.

    """
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PeersFileError("the file is not UTF-8 text") from exc
    # A reader can catch a file emptied before it is rewritten.
    if not text.strip():
        raise PeersFileError("the file is empty, so a comment is how to list nobody")

    net = ipaddress.IPv4Network(network, strict=False)
    server = net.network_address + 1
    reserved = (net.network_address, net.broadcast_address)
    peers: list[Peer] = []
    keys: set[str] = set()
    addresses: set[ipaddress.IPv4Address] = set()

    for number, name, fields in _peer_blocks(text):
        where = f"[Peer] at line {number}"
        if set(fields) != {"PublicKey", "AllowedIPs"}:
            raise PeersFileError(f"{where}: it needs PublicKey and AllowedIPs")
        key = _canonical_key(fields["PublicKey"])
        if key is None:
            raise PeersFileError(f"{where}: PublicKey is not a WireGuard key")
        host, _, prefix = fields["AllowedIPs"].partition("/")
        try:
            address = ipaddress.IPv4Address(host)
        except ValueError as exc:
            raise PeersFileError(f"{where}: AllowedIPs is not one IPv4 /32") from exc
        if prefix != "32":
            raise PeersFileError(f"{where}: AllowedIPs is not one IPv4 /32")
        if address not in net or address in reserved:
            raise PeersFileError(f"{where}: {address} is not a host in {net}")
        if address == server:
            raise PeersFileError(f"{where}: {address} is the server's own address")
        if key in keys:
            raise PeersFileError(f"{where}: its PublicKey is already in the file")
        if address in addresses:
            raise PeersFileError(f"{where}: {address} is already in the file")
        keys.add(key)
        addresses.add(address)
        peers.append(Peer(name, key, str(address)))
    return peers


def parse_server_key(data: bytes) -> str:
    """Return the server private key held in data.

    Raises:
        ValueError: data is not one WireGuard key. The message never quotes it.

    """
    key = _canonical_key(data.decode("ascii", errors="replace").strip())
    if key is None:
        raise ValueError("it is not a base64 WireGuard private key")
    return key


def _cache_dir(cfg) -> Path:
    return cfg.pki_dir / "wireguard" / "shared"


def _keep(path: Path, data: bytes) -> None:
    """Keep data as the last good copy, readable by this user alone."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_file_atomic(path, data, 0o600)


def _fetched_or_cached[T](
    data: bytes | None, parse: Callable[[bytes], T], cache: Path, what: str
) -> T:
    """Parse the fetched bytes, falling back to the last good copy, or exit."""
    if data is not None:
        try:
            parsed = parse(data)
        except ValueError as exc:
            logger.error(f"WireGuard {what} rejected: {exc}")
        else:
            _keep(cache, data)
            return parsed
    cached = read_or_none(cache)
    if cached is not None:
        try:
            parsed = parse(cached)
        except ValueError as exc:
            logger.error(f"Cached WireGuard {what} rejected: {exc}")
        else:
            logger.warning(f"Using the cached WireGuard {what}")
            return parsed
    logger.error(
        f"No usable WireGuard {what} from the secrets provider and none cached."
        " Refusing to start with a key or peer list of this server's own."
    )
    sys.exit(1)


def load_shared_identity(cfg) -> tuple[LiveIdentity, list[Peer]]:
    """Return the shared identity to start on and its peers, exiting without both."""
    key_data = peers_data = None
    with secrets_manager(cfg) as manager:
        if check_provider(manager, cfg.secrets_provider):
            key_data = fetch_secret(
                manager,
                cfg.secrets_provider,
                cfg.secrets_wg_server_key_path,
                "WireGuard server key",
            )
            peers_data = fetch_secret(
                manager,
                cfg.secrets_provider,
                cfg.secrets_wg_peers_path,
                "WireGuard peers file",
            )
    private_key = _fetched_or_cached(
        key_data, parse_server_key, _cache_dir(cfg) / "server.key", "server key"
    )
    applied, peers = _fetched_or_cached(
        peers_data,
        lambda data: (data, parse_peers(data, cfg.wg_network)),
        _cache_dir(cfg) / "peers.conf",
        "peers file",
    )
    # A start on the cached list is this server's first failed read of the file.
    failures = int(applied != peers_data)
    return LiveIdentity(private_key, applied, failures), peers


def _write_server_config(cfg, private_key: str, peers: list[Peer]) -> None:
    content = render_server_config(
        private_key=private_key,
        network=cfg.wg_network,
        listen_port=cfg.wg_port,
        mtu=cfg.wg_mtu,
        peers=[(peer.name, peer.public_key, peer.address) for peer in peers],
        post_up=cfg.wg_post_up,
        post_down=cfg.wg_post_down,
    )
    # wg0.conf embeds the server private key - 0600 from creation.
    write_secret(cfg.wg_conf, content)


def setup_shared_wireguard(cfg) -> LiveIdentity:
    """Write wg0.conf from the shared key and peers file, and return what it holds."""
    live, peers = load_shared_identity(cfg)
    if any((cfg.pki_dir / "wireguard" / "peers").glob("*.pub")):
        logger.warning(
            "Peers issued by this server are ignored: the peers file is the only"
            " peer list while CULVERT_SECRETS_WG_PEERS_PATH is set"
        )
    with peer_lifecycle_lock(cfg.pki_dir):
        _write_server_config(cfg, live.private_key, peers)
    logger.info(f"WireGuard server public key: {derive_public_key(live.private_key)}")
    logger.info(f"WireGuard peers from the secrets provider: {len(peers)}")
    return live


def _sync_kept_list(cfg, live: LiveIdentity) -> None:
    """Give wg0 the kept list if it has not taken it, so a removed peer goes."""
    if live.applied is None:
        with peer_lifecycle_lock(cfg.pki_dir):
            sync_running_interface(cfg.wg_conf)


def refresh_peers(cfg, live: LiveIdentity) -> str | None:
    """Apply a changed peers file to the running interface.

    A file that cannot be fetched or is refused leaves the last good list in
    place. A peer no longer listed loses its session at once.

    Args:
        cfg: The server's Config.
        live: What this process's wg0 holds, updated as files are read.

    Returns:
        Why the file is not applied, or None when wg0 holds it.

    Raises:
        WireGuardSyncError: wg0 did not take the list, so the next call retries.

    """
    ref = cfg.secrets_wg_peers_path
    with secrets_manager(cfg) as manager:
        try:
            data = read_secret(manager, cfg.secrets_provider, ref)
        except Exception as e:
            _sync_kept_list(cfg, live)
            return f"Failed to fetch WireGuard peers file from '{ref}': {e}"
    if data == live.applied:
        return None
    try:
        peers = parse_peers(data, cfg.wg_network)
    except PeersFileError as exc:
        _sync_kept_list(cfg, live)
        return f"WireGuard peers file rejected, keeping the last list: {exc}"
    synced = False
    # wg0.conf and the cache change before wg0 does, so a failure needs a full retry.
    live.applied = None
    try:
        with peer_lifecycle_lock(cfg.pki_dir):
            _write_server_config(cfg, live.private_key, peers)
            synced = sync_running_interface(cfg.wg_conf)
    finally:
        # Kept even if wg0 did not take it: a removed peer must not return at restart.
        _keep(_cache_dir(cfg) / "peers.conf", data)
    if not synced:
        return "wg0 is not up, so the new peers file is not applied"
    live.applied = data
    logger.info(f"WireGuard peers updated: {len(peers)}")
    return None


def poll_peers(cfg, live: LiveIdentity, last: str | None) -> str | None:
    """Refresh once, counting each failure and logging it when it differs from last."""
    try:
        failure = refresh_peers(cfg, live)
    except Exception as e:
        failure = f"WireGuard peers refresh error: {e}"
    if failure:
        live.failures += 1
    if failure != last:
        if failure:
            logger.error(failure)
        else:
            logger.info("WireGuard peers refresh works again")
    return failure


def start_peer_refresh(cfg, proc_manager, live: LiveIdentity) -> None:
    """Read the peers file again in the background, on the CRL's poll interval."""
    step = cfg.crl_poll_seconds or cfg.crl_refresh_hours * 3600
    if step <= 0:
        logger.warning(
            "CULVERT_CRL_POLL_SECONDS and CULVERT_CRL_REFRESH_HOURS are both 0, so"
            " the WireGuard peers file is read at start only"
        )
        return

    def refresh_loop():
        failure = None
        while True:
            time.sleep(step)
            if proc_manager.shutdown_requested:
                break
            failure = poll_peers(cfg, live, failure)

    threading.Thread(target=refresh_loop, daemon=True).start()
    logger.info(f"WireGuard peers file read every {step} s")


def cached_peer_names(cfg) -> dict[str, str]:
    """Map each named peer's public key to its name, from the last accepted file."""
    data = read_or_none(_cache_dir(cfg) / "peers.conf")
    if data is None:
        return {}
    try:
        peers = parse_peers(data, cfg.wg_network)
    except PeersFileError:
        return {}
    return {peer.public_key: peer.name for peer in peers if peer.name}
