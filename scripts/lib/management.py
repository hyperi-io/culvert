#  Project:      culvert
#  File:         management.py
#  Purpose:      End a revoked client's live sessions over the OpenVPN management sockets
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""OpenVPN management interface client, for ending a client's live sessions.

A revoked certificate is refused at the next TLS handshake, which for a session
already up is the next renegotiation. Ending the session on its listener's
management socket ends it now.
"""

import socket
import threading
from collections.abc import Collection, Iterator
from pathlib import Path

from scalo.logger import logger

from lib.pki import revoked_serials, validate_client_name

RUN_DIR = Path("/run/vpn")
PASSWORD_FILE = Path("/etc/vpn/management.pwd")
# Written by scripts/record-serial.sh: one file a tunnel address,
# "issuer-fingerprint serial time".
SERIALS_DIR = Path("/run/culvert-serials")
TIMEOUT_SECONDS = 5.0

_PASSWORD_PROMPT = b"ENTER PASSWORD:"
_MAX_LINE_BYTES = 64 * 1024  # a status line is well under 1 KiB


class ManagementError(RuntimeError):
    """A management socket answered, but not with a usable result."""


def _lines(sock: socket.socket) -> Iterator[str]:
    """Yield what the server sends, one line at a time.

    The password prompt carries no newline, so it is yielded as its own line.
    """
    buf = b""
    while True:
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield line.decode("utf-8", errors="replace").strip()
        if buf.startswith(_PASSWORD_PROMPT):
            buf = buf[len(_PASSWORD_PROMPT) :]
            yield _PASSWORD_PROMPT.decode()
            continue
        chunk = sock.recv(4096)
        if not chunk:
            return
        buf += chunk
        if len(buf) > _MAX_LINE_BYTES:
            raise ManagementError(
                f"management reply line passed {_MAX_LINE_BYTES} bytes"
            )


def _ask(socket_path: Path, command: str, password: str, timeout: float) -> list[str]:
    """Send one command on a management socket and return the reply's lines.

    The last line is the `SUCCESS:`, `ERROR:` or `END` that closed the reply.
    """
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(socket_path))
        asked = False
        reply: list[str] = []
        for line in _lines(sock):
            if line == _PASSWORD_PROMPT.decode():
                if not password:
                    raise ManagementError("it wants a password and none is available")
                sock.sendall(password.encode() + b"\n")
            elif line.startswith(">"):
                if line.startswith(">INFO") and not asked:
                    sock.sendall(f"{command}\n".encode())
                    asked = True
            elif line == "END" or line.startswith(("SUCCESS:", "ERROR:")):
                if asked:
                    sock.sendall(b"quit\n")
                    return [*reply, line]
                if line.startswith("ERROR:"):
                    raise ManagementError("it refused the password")
            elif asked:
                reply.append(line)
        raise ManagementError("it closed the connection without a reply")


def _password(password_file: Path) -> str:
    """Return the management password, or "" where the sockets ask for none."""
    if not password_file.exists():
        return ""
    return password_file.read_text(encoding="utf-8").strip()


def relay_socket(management: Path) -> Path:
    """Return the pass-through socket beside a listener's management socket."""
    return management.with_name(management.name.replace("management-", "passthrough-"))


def management_socket(run_dir: Path, listener: str) -> Path:
    """Return the socket that reaches a listener's management interface.

    OpenVPN serves one management client at a time, and in OAuth2 mode that is
    openvpn-auth-oauth2, so the way in is the pass-through socket it opens.
    """
    own = run_dir / f"management-{listener}.sock"
    relay = relay_socket(own)
    return relay if relay.exists() else own


def _recorded_serial(
    serials_dir: Path, session: dict[str, str]
) -> tuple[str, int] | None:
    """Return the session's issuer and serial, or None when it wasn't recorded.

    The record's connect time must match the session's, because a tunnel address
    passes to the next client.
    """
    try:
        record = serials_dir / session["Virtual Address"]
        issuer, serial, since = record.read_text(encoding="utf-8").split()
        if since != session["Connected Since (time_t)"]:
            return None
        return issuer.replace(":", "").lower(), int(serial.replace(":", ""), 16)
    except KeyError, OSError, ValueError:
        return None


def _list_sessions(
    socket_path: Path, password: str, timeout: float
) -> list[dict[str, str]]:
    """Return the listener's live sessions, one mapping a CLIENT_LIST row."""
    columns: list[str] = []
    sessions: list[dict[str, str]] = []
    for line in _ask(socket_path, "status 3", password, timeout):
        fields = line.split("\t")
        if fields[:2] == ["HEADER", "CLIENT_LIST"]:
            columns = fields[2:]
        elif fields[0] == "CLIENT_LIST":
            sessions.append(dict(zip(columns, fields[1:], strict=False)))
    if not columns:
        raise ManagementError("its status reply held no client list")
    return sessions


def end_revoked_sessions(
    listener: str,
    revoked: Collection[tuple[str, int]],
    run_dir: Path = RUN_DIR,
    password_file: Path = PASSWORD_FILE,
    serials_dir: Path = SERIALS_DIR,
    timeout: float = TIMEOUT_SECONDS,
    *,
    unrecorded: bool = True,
) -> None:
    """End the listener's sessions on a revoked certificate.

    With unrecorded, a session with no recorded serial is ended too, because it
    may be on a revoked certificate: a good client reconnects and a revoked one
    is refused.

    Raises:
        OSError: The socket can't be reached or stops answering.
        ManagementError: It lists no clients, or keeps one it was told to end.

    """
    socket_path = management_socket(run_dir, listener)
    password = _password(password_file)
    refused: set[str] = set()
    for session in _list_sessions(socket_path, password, timeout):
        serial = _recorded_serial(serials_dir, session)
        if serial is None and unrecorded:
            why = "no record of its serial"
        elif serial in revoked:
            why = "certificate revoked"
        else:
            continue
        client = session.get("Client ID", "")
        # client-kill tells the client to reconnect at once. `kill <name>` leaves
        # it waiting out its ping-restart, a minute by default.
        reply = _ask(socket_path, f"client-kill {client}", password, timeout)[-1]
        if reply.startswith("SUCCESS:"):
            logger.info(
                f"Ending {session.get('Common Name')}'s session on {listener},"
                f" {why}: {reply}"
            )
        else:
            refused.add(client)
    if not refused:
        return
    # The command also fails for a client that left after it was listed.
    listed = {
        s.get("Client ID") for s in _list_sessions(socket_path, password, timeout)
    }
    if kept := refused & listed:
        raise ManagementError(f"it would not end client {', '.join(sorted(kept))}")


class RevocationCheck:
    """End the sessions the CRL revokes, and leave every other one up.

    Each call ends every session whose recorded serial the CRL holds. A session
    with no record is ended once for each new serial, so a server on its own
    templates is not cycled at every call. A listener that fails stays due.
    """

    def __init__(
        self,
        cfg,
        proc_manager,
        run_dir: Path = RUN_DIR,
        password_file: Path = PASSWORD_FILE,
        serials_dir: Path = SERIALS_DIR,
    ) -> None:
        """Take the revocations in the CRL on disk as already dealt with."""
        self._pki_dir = cfg.pki_dir
        self._proc_manager = proc_manager
        self._paths = (run_dir, password_file, serials_dir)
        self._seen = revoked_serials(cfg.pki_dir) or frozenset()
        # Listeners whose unrecorded sessions are still to be ended.
        self._due: set[str] = set()
        # A failure is logged once, and a signal refused once isn't sent again.
        self._failing: set[str] = set()
        self._unsignallable: set[str] = set()
        self._lock = threading.Lock()

    def __call__(self) -> None:
        """Read the CRL, and end what it revokes on every listener."""
        with self._lock:
            read = revoked_serials(self._pki_dir)
            # A list that can't be read says nothing, so the last one read stands.
            revoked = self._seen if read is None else read
            live = [
                name
                for name, proc in list(self._proc_manager.processes.items())
                if name.startswith("openvpn-") and proc.poll() is None
            ]
            if newly := revoked - self._seen:
                logger.info("CRL revokes new certificates", count=len(newly))
                self._due.update(live)
            self._seen = revoked
            if not revoked:
                self._due.clear()
                self._failing.clear()
                return
            for name in live:
                self._end_on(name, revoked)

    def _end_on(self, name: str, revoked: Collection[tuple[str, int]]) -> None:
        """End one listener's revoked sessions, or leave it due for the next call."""
        listener = name.removeprefix("openvpn-")
        due = name in self._due
        try:
            end_revoked_sessions(listener, revoked, *self._paths, unrecorded=due)
        except (OSError, ManagementError) as exc:
            if not (due and self._restart(name, exc)):
                if name not in self._failing:
                    self._failing.add(name)
                    logger.warning(
                        f"Cannot end revoked sessions on {name}: {exc}."
                        " Trying again at the next check."
                    )
                return
        self._due.discard(name)
        self._failing.discard(name)

    def _restart(self, name: str, why: Exception) -> bool:
        """Restart a listener so every client reconnects. False where it can't be."""
        if name in self._unsignallable:
            return False
        logger.warning(
            f"Cannot end sessions on {name} one by one: {why}. Restarting it, so"
            " every client on it reconnects through the new CRL."
        )
        if self._proc_manager.end_all_sessions(name):
            return True
        self._unsignallable.add(name)
        return False


def kill_client_sessions(
    client_name: str,
    run_dir: Path = RUN_DIR,
    password_file: Path = PASSWORD_FILE,
    timeout: float = TIMEOUT_SECONDS,
) -> int:
    """End the client's live sessions on every listener, and return how many sockets held one.

    A socket that is missing, silent or refusing is a warning and never an
    error: the CRL already blocks the client's next handshake. The management
    password, read from password_file when a socket asks for one, is never logged.
    """
    if not validate_client_name(client_name):
        raise ValueError(f"not a client name: {client_name!r}")

    password = _password(password_file)

    killed = 0
    for direct in sorted(run_dir.glob("management-*.sock")):
        listener = direct.stem.removeprefix("management-")
        socket_path = management_socket(run_dir, listener)
        try:
            reply = _ask(socket_path, f"kill {client_name}", password, timeout)[-1]
        except (OSError, ManagementError) as exc:
            logger.warning(
                f"Could not end live sessions on {socket_path.name}: {exc}."
                " The CRL still refuses the client's next handshake.",
            )
            continue
        if reply.startswith("SUCCESS:"):
            killed += 1
            logger.info(f"Ended live sessions on {socket_path.name}: {reply}")
        else:
            logger.debug(f"No live session on {socket_path.name}: {reply}")
    return killed
