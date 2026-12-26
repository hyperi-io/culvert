#  Project:      culvert
#  File:         test_management.py
#  Purpose:      Tests for ending a revoked client's live OpenVPN sessions
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

import io
import signal
import socket
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import FakeManagement
from cryptography.hazmat.primitives import hashes
from lib.management import (
    ManagementError,
    RevocationCheck,
    _lines,
    end_revoked_sessions,
    kill_client_sessions,
)
from scalo.logger import logger

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def logged():
    """Everything logged at DEBUG during the test."""
    sink = io.StringIO()
    sink_id = logger.add(sink, level="DEBUG")
    yield sink
    logger.remove(sink_id)


class TestKillClientSessions:
    def test_sends_kill_on_every_listener(self, management_dir):
        servers = [management_dir.add(name) for name in ("udp", "tcp", "https")]
        assert kill_client_sessions("alice", management_dir, management_dir / "no") == 3
        assert all(s.handled.wait(5) for s in servers)
        assert [s.commands for s in servers] == [["kill alice", "quit"]] * 3

    def test_password_is_sent_when_asked_and_never_logged(self, management_dir, logged):
        server = management_dir.add(mode="password", password="s3cret-value")
        password_file = management_dir / "management.pwd"
        password_file.write_text("s3cret-value\n", encoding="utf-8")

        assert kill_client_sessions("alice", management_dir, password_file) == 1
        assert server.passwords == ["s3cret-value"]
        assert "s3cret-value" not in logged.getvalue()

    @pytest.mark.parametrize(
        ("mode", "timeout", "warns"),
        [
            # Only the silent socket is meant to run into its deadline.
            ("not-found", 10, False),
            ("bad-password", 10, True),
            ("silent", 0.3, True),
        ],
    )
    def test_a_socket_that_cannot_help_is_not_an_error(
        self, management_dir, logged, mode, timeout, warns
    ):
        management_dir.add(mode=mode, password="x")
        no_password = management_dir / "no"
        assert kill_client_sessions("alice", management_dir, no_password, timeout) == 0
        assert ("Could not end live sessions" in logged.getvalue()) is warns

    def test_a_password_wanted_but_not_available_is_a_warning(
        self, management_dir, logged
    ):
        management_dir.add(mode="password", password="x")
        assert kill_client_sessions("alice", management_dir, management_dir / "no") == 0
        assert "none is available" in logged.getvalue()

    def test_a_stale_socket_with_no_listener_is_a_warning(self, management_dir, logged):
        stale = management_dir / "management-udp.sock"
        with socket.socket(socket.AF_UNIX) as bound:
            bound.bind(str(stale))
        assert kill_client_sessions("alice", management_dir, management_dir / "no") == 0
        assert "Could not end live sessions" in logged.getvalue()

    def test_a_listener_with_a_passthrough_is_asked_through_it(self, management_dir):
        """With OIDC the direct socket is held, and answers nobody else."""
        direct = management_dir.add(mode="silent")
        relay = FakeManagement(management_dir / "passthrough-udp.sock")
        management_dir.servers.append(relay)

        assert kill_client_sessions("alice", management_dir, management_dir / "no") == 1
        assert relay.handled.wait(5)
        assert relay.commands == ["kill alice", "quit"]
        assert direct.commands == []

    def test_no_sockets_is_zero(self, management_dir):
        assert kill_client_sessions("alice", management_dir, management_dir / "no") == 0

    @pytest.mark.parametrize("name", ["a b", "alice\nkill bob", "", "../x"])
    def test_a_name_that_is_not_a_client_name_never_reaches_a_socket(
        self, management_dir, name
    ):
        server = management_dir.add()
        with pytest.raises(ValueError):
            kill_client_sessions(name, management_dir, management_dir / "no")
        assert server.commands == []


SERIAL = 0xDE58
# A CA's fingerprint, as OpenVPN writes one.
ISSUER = ":".join(["ab"] * 32)
REVOKED = ("ab" * 32, SERIAL)
SINCE = "1798089947"


def _record(
    serials_dir, address: str, serial: str, since: str = SINCE, issuer: str = ISSUER
) -> None:
    """One record, as scripts/record-serial.sh writes it."""
    line = f"{issuer} {serial} {since}\n"
    (serials_dir / address).write_text(line, encoding="utf-8")


def _session(name: str, address: str, cid: str) -> tuple[str, str, str, str]:
    return (name, address, SINCE, cid)


class TestEndRevokedSessions:
    @pytest.mark.parametrize(
        ("serial", "since", "ended"),
        [
            pytest.param("de:58", SINCE, True, id="revoked"),
            pytest.param("25:34", SINCE, False, id="not_revoked"),
            pytest.param("25:34", "1", True, id="an_earlier_sessions_record"),
            pytest.param("", SINCE, True, id="no_serial"),
            pytest.param(None, SINCE, True, id="no_record"),
        ],
    )
    @pytest.mark.parametrize("issuer", [ISSUER, ""], ids=["issuer", "no_issuer"])
    def test_only_a_revoked_or_unmatched_session_ends(
        self, management_dir, serial, since, ended, issuer
    ):
        session = _session("alice", "10.8.0.2", "7")
        server = management_dir.add(sessions=[session])
        if serial is not None:
            _record(management_dir, "10.8.0.2", serial, since, issuer)

        end_revoked_sessions(
            "udp", {REVOKED}, management_dir, management_dir / "no", management_dir
        )

        # A record with no issuer is no record.
        assert ("client-kill 7" in server.commands) is (ended or not issuer)

    def test_another_cas_certificate_with_the_same_serial_stays_up(
        self, management_dir
    ):
        server = management_dir.add(sessions=[_session("alice", "10.8.0.2", "7")])
        _record(management_dir, "10.8.0.2", "de:58", issuer=":".join(["cd"] * 32))

        end_revoked_sessions(
            "udp", {REVOKED}, management_dir, management_dir / "no", management_dir
        )

        assert _kills(server) == 0

    def test_the_other_sessions_of_the_same_name_stay_up(self, management_dir):
        sessions = [
            _session("alice", "10.8.0.2", "1"),
            _session("alice", "10.8.0.3", "2"),
        ]
        server = management_dir.add(sessions=sessions)
        _record(management_dir, "10.8.0.2", "de:58")
        _record(management_dir, "10.8.0.3", "25:34")

        end_revoked_sessions(
            "udp", {REVOKED}, management_dir, management_dir / "no", management_dir
        )

        assert [c for c in server.commands if c.startswith("client-kill")] == [
            "client-kill 1"
        ]

    def test_the_passthrough_socket_is_used_where_there_is_one(self, management_dir):
        direct = management_dir.add(sessions=[])
        relay = FakeManagement(management_dir / "passthrough-udp.sock", sessions=[])
        management_dir.servers.append(relay)

        end_revoked_sessions(
            "udp", {REVOKED}, management_dir, management_dir / "no", management_dir
        )

        assert relay.commands[0] == "status 3"
        assert direct.commands == []

    def test_a_reply_with_no_client_list_is_an_error(self, management_dir):
        management_dir.add()
        with pytest.raises(ManagementError, match="no client list"):
            end_revoked_sessions(
                "udp", {REVOKED}, management_dir, management_dir / "no", management_dir
            )


@pytest.fixture
def ca(tmp_path, issue_cert):
    """The server's CA, on disk, with the fingerprint a session record names."""
    made = issue_cert("culvert-test-ca", is_ca=True)
    (tmp_path / "ca.crt").write_bytes(made.cert_pem)
    made.fingerprint = made.cert.fingerprint(hashes.SHA256()).hex(":")
    return made


@pytest.fixture
def check(tmp_path, ca, write_crl, management_dir, manager):
    """A server whose CRL revokes nothing yet, with one live UDP listener."""
    expiry = datetime.now(UTC) + timedelta(days=30)

    def revoke(*serials: int) -> None:
        write_crl(tmp_path / "crl.pem", expiry, issuer=ca, revoked=list(serials))

    revoke()
    manager.start("openvpn-udp", ["sleep", "30"])
    cfg = SimpleNamespace(pki_dir=tmp_path)
    run = RevocationCheck(
        cfg, manager, management_dir, management_dir / "no", management_dir
    )
    return run, revoke


class TestRevocationCheck:
    def test_a_new_revocation_ends_the_session(self, check, management_dir, ca):
        run, revoke = check
        server = management_dir.add(sessions=[_session("alice", "10.8.0.2", "7")])
        server.on_kill = lambda: server.sessions.clear()
        _record(management_dir, "10.8.0.2", "de:58", issuer=ca.fingerprint)

        revoke(SERIAL)
        run()
        run()

        assert server.commands.count("client-kill 7") == 1

    def test_a_crl_revoking_nothing_new_touches_no_session(
        self, check, management_dir, manager
    ):
        run, revoke = check
        server = management_dir.add(sessions=[_session("alice", "10.8.0.2", "7")])

        revoke()
        run()

        assert server.commands == []
        assert manager.processes["openvpn-udp"].poll() is None

    def test_a_revocation_already_on_disk_is_not_a_new_one(
        self, check, management_dir, manager, tmp_path
    ):
        """A server start must not end an unrecorded session for an old one."""
        _, revoke = check
        revoke(SERIAL)
        cfg = SimpleNamespace(pki_dir=tmp_path)
        run = RevocationCheck(
            cfg, manager, management_dir, management_dir / "no", management_dir
        )
        server = management_dir.add(sessions=[_session("alice", "10.8.0.2", "7")])

        run()

        assert _kills(server) == 0

    @pytest.mark.parametrize("damage", ["gone", "garbage"])
    def test_an_unreadable_list_keeps_the_last_revocations(
        self, check, management_dir, ca, tmp_path, damage
    ):
        """OpenVPN keeps its last list, so a session still due is still ended."""
        run, revoke = check
        server = management_dir.add(sessions=[])
        revoke(SERIAL)
        run()
        _record(management_dir, "10.8.0.2", "de:58", issuer=ca.fingerprint)
        server.sessions.append(_session("alice", "10.8.0.2", "7"))
        if damage == "gone":
            (tmp_path / "crl.pem").unlink()
        else:
            (tmp_path / "crl.pem").write_text("half a li", encoding="utf-8")

        run()

        assert _kills(server) == 1
        # The same list back is not a new revocation, so an unrecorded session stays.
        revoke(SERIAL)
        server.sessions[:] = [_session("bob", "10.8.0.3", "8")]
        run()
        assert _kills(server) == 1

    def test_a_listener_that_cannot_be_asked_is_restarted(self, check, manager):
        """Every client reconnects through the CRL, which a revoked one can't."""
        run, revoke = check

        revoke(SERIAL)
        run()

        assert manager.processes["openvpn-udp"].wait(timeout=10) == -signal.SIGUSR1


class _Unsignallable:
    """A listener this process may not signal, as without the KILL capability."""

    pid = 0

    def poll(self):
        return None

    def send_signal(self, _signal):
        raise PermissionError

    def kill(self):
        pass

    def wait(self, timeout=None):
        return 0


@pytest.fixture
def signals_refused(tmp_path, ca, write_crl, management_dir, manager):
    """A check on a UDP listener that can only be dealt with over its socket."""
    expiry = datetime.now(UTC) + timedelta(days=30)

    def revoke(*serials: int) -> None:
        write_crl(tmp_path / "crl.pem", expiry, issuer=ca, revoked=list(serials))

    revoke()
    manager.processes["openvpn-udp"] = _Unsignallable()
    cfg = SimpleNamespace(pki_dir=tmp_path)
    run = RevocationCheck(
        cfg, manager, management_dir, management_dir / "no", management_dir
    )
    return run, revoke


def _kills(server: FakeManagement) -> int:
    return server.commands.count("client-kill 7")


class TestAFailedEndIsNotRecordedAsDone:
    """The session has no record, so only a sweep that is still due ends it."""

    @pytest.mark.parametrize(
        "mode",
        [
            pytest.param("not-found", id="the_kill_is_refused"),
            pytest.param("hang-up", id="the_socket_is_busy"),
        ],
    )
    def test_the_next_check_tries_again(self, signals_refused, management_dir, mode):
        run, revoke = signals_refused
        sessions = [_session("alice", "10.8.0.2", "7")]
        server = management_dir.add(mode=mode, sessions=sessions)
        revoke(SERIAL)
        run()
        tried = _kills(server)
        server.mode = "plain"

        run()

        assert _kills(server) == tried + 1
        run()
        assert _kills(server) == tried + 1

    def test_a_failure_is_logged_once(self, signals_refused, management_dir, logged):
        run, revoke = signals_refused
        management_dir.add(mode="hang-up")
        revoke(SERIAL)

        for _ in range(3):
            run()

        assert logged.getvalue().count("Trying again at the next check") == 1
        assert logged.getvalue().count("Not allowed to signal") == 1


class TestWhatALaterCheckFinds:
    def test_a_client_gone_before_its_kill_is_not_a_failure(
        self, check, management_dir, manager
    ):
        run, revoke = check
        server = management_dir.add(
            mode="not-found", sessions=[_session("alice", "10.8.0.2", "7")]
        )
        server.on_kill = lambda: server.sessions.clear()

        revoke(SERIAL)
        run()

        assert _kills(server) == 1
        # Still running a second later, so it was not restarted.
        with pytest.raises(subprocess.TimeoutExpired):
            manager.processes["openvpn-udp"].wait(timeout=1)

    def test_a_serial_taken_off_the_crl_counts_as_new_again(
        self, check, management_dir
    ):
        run, revoke = check
        server = management_dir.add(sessions=[_session("alice", "10.8.0.2", "7")])
        for serials in ([SERIAL], [], [SERIAL]):
            revoke(*serials)
            run()

        assert _kills(server) == 2

    def test_a_session_that_arrives_after_the_crl_is_ended(
        self, check, management_dir, ca
    ):
        """Its handshake passed the old CRL, and no list held it yet."""
        run, revoke = check
        server = management_dir.add(sessions=[])
        revoke(SERIAL)
        run()
        _record(management_dir, "10.8.0.2", "de:58", issuer=ca.fingerprint)
        server.sessions.append(_session("alice", "10.8.0.2", "7"))

        run()

        assert _kills(server) == 1

    def test_an_unrecorded_session_is_not_ended_at_every_check(
        self, check, management_dir
    ):
        """A server on its own templates records nothing."""
        run, revoke = check
        server = management_dir.add(sessions=[_session("alice", "10.8.0.2", "7")])
        revoke(SERIAL)

        for _ in range(3):
            run()

        assert _kills(server) == 1


class TestRecordSerial:
    """scripts/record-serial.sh, run as OpenVPN runs it, on a scratch directory."""

    @pytest.fixture
    def hook(self, tmp_path):
        source = (REPO_ROOT / "scripts" / "record-serial.sh").read_text("utf-8")
        assert "/run/culvert-serials" in source
        script = tmp_path / "record-serial"
        script.write_text(
            source.replace("/run/culvert-serials", str(tmp_path)), encoding="utf-8"
        )

        def run(*args: str) -> None:
            env = {
                "tls_digest_sha256_1": "ab:cd",
                "tls_serial_hex_0": "25:34",
                "time_unix": SINCE,
            }
            subprocess.run(["sh", str(script), *args], env=env, check=True)

        return run

    @pytest.mark.parametrize(
        ("args", "before", "after"),
        [
            pytest.param(("add", "10.8.0.2"), None, "25:34", id="add"),
            pytest.param(("update", "10.8.0.2"), "file", "25:34", id="update"),
            pytest.param(("delete", "10.8.0.2"), "file", None, id="delete"),
            # Removed, not overwritten, so a write that fails leaves no old record.
            pytest.param(("add", "10.8.0.2"), "link", "25:34", id="replaced"),
        ],
    )
    def test_no_earlier_clients_record_stands(
        self, hook, tmp_path, args, before, after
    ):
        record = tmp_path / "10.8.0.2"
        old = tmp_path / "old"
        if before == "file":
            _record(tmp_path, record.name, "de:58", "1")
        elif before == "link":
            _record(tmp_path, old.name, "de:58", "1")
            record.symlink_to(old)

        hook(*args)

        if after is None:
            assert not record.exists()
        else:
            assert record.read_text(encoding="utf-8") == f"ab:cd {after} {SINCE}\n"
        if before == "link":
            assert old.read_text(encoding="utf-8") == f"{ISSUER} de:58 1\n"

    def test_a_failed_write_still_exits_0(self, hook, tmp_path):
        """A non-zero exit would make OpenVPN drop the client's address."""
        (tmp_path / "10.8.0.2").mkdir()

        hook("add", "10.8.0.2")

    def test_a_subnet_behind_a_client_is_not_recorded(self, hook, tmp_path):
        parent = tmp_path / "10.9.0.0"
        parent.mkdir()

        hook("add", "10.9.0.0/24")

        assert list(parent.iterdir()) == []


@pytest.mark.parametrize(
    ("sent", "lines"),
    [
        (b"SUCCESS: done\n", ["SUCCESS: done"]),
        (b"x" * 60_000 + b"\n", ["x" * 60_000]),
        (b"x" * 100_000, None),
        (b"\x00\xff" * 40_000, None),
    ],
    ids=["a-line", "a-long-line", "no-newline", "binary"],
)
def test_reply_lines_are_capped(sent, lines):
    """A peer that never sends a newline can't grow the read buffer without bound."""
    ours, theirs = socket.socketpair()
    with ours, theirs:
        theirs.sendall(sent)
        theirs.shutdown(socket.SHUT_WR)
        if lines is None:
            with pytest.raises(ManagementError, match="passed"):
                list(_lines(ours))
        else:
            assert list(_lines(ours)) == lines
