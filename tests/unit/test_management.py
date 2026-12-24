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
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from conftest import FakeManagement
from lib.management import (
    ManagementError,
    RevocationCheck,
    _lines,
    end_revoked_sessions,
    kill_client_sessions,
)
from scalo.logger import logger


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
        ("mode", "warns"),
        [
            ("not-found", False),
            ("bad-password", True),
            ("silent", True),
        ],
    )
    def test_a_socket_that_cannot_help_is_not_an_error(
        self, management_dir, logged, mode, warns
    ):
        management_dir.add(mode=mode, password="x")
        assert (
            kill_client_sessions("alice", management_dir, management_dir / "no", 0.3)
            == 0
        )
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


REVOKED = 0xDE58
SINCE = "1798089947"


def _record(serials_dir, address: str, serial: str, since: str = SINCE) -> None:
    """One record, as scripts/record-serial.sh writes it."""
    (serials_dir / address).write_text(f"{serial} {since}\n", encoding="utf-8")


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
    def test_only_a_revoked_or_unmatched_session_ends(
        self, management_dir, serial, since, ended
    ):
        session = _session("alice", "10.8.0.2", "7")
        server = management_dir.add(sessions=[session])
        if serial is not None:
            _record(management_dir, "10.8.0.2", serial, since)

        end_revoked_sessions(
            "udp", {REVOKED}, management_dir, management_dir / "no", management_dir
        )

        assert ("client-kill 7" in server.commands) is ended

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


class TestRevocationCheck:
    @pytest.fixture
    def check(self, tmp_path, issue_cert, write_crl, management_dir, manager):
        """A server whose CRL revokes nothing yet, with one live UDP listener."""
        ca = issue_cert("culvert-test-ca", is_ca=True)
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

    def test_a_new_revocation_ends_the_session_once(self, check, management_dir):
        run, revoke = check
        server = management_dir.add(sessions=[_session("alice", "10.8.0.2", "7")])
        _record(management_dir, "10.8.0.2", "de:58")

        revoke(REVOKED)
        run()
        assert server.handled.wait(5)
        first = list(server.commands)
        run()

        assert "client-kill 7" in first
        assert server.commands == first

    def test_a_crl_revoking_nothing_new_touches_no_session(
        self, check, management_dir, manager
    ):
        run, revoke = check
        server = management_dir.add(sessions=[_session("alice", "10.8.0.2", "7")])

        revoke()
        run()

        assert server.commands == []
        assert manager.processes["openvpn-udp"].poll() is None

    def test_a_listener_that_cannot_be_asked_is_restarted(self, check, manager):
        """Every client reconnects through the CRL, which a revoked one can't."""
        run, revoke = check

        revoke(REVOKED)
        run()

        assert manager.processes["openvpn-udp"].wait(timeout=10) == -signal.SIGUSR1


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
