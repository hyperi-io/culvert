#  Project:      culvert
#  File:         test_process.py
#  Purpose:      Tests for process management module
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

import io
import shutil
import signal
import stat
import subprocess
import threading
import time
from types import SimpleNamespace

import pytest
from lib.process import (
    run,
    setup_directories,
    setup_scripts,
    write_file_atomic,
    write_secret,
)
from scalo.logger import logger


class TestWriteFileAtomic:
    def test_replaces_with_the_mode_and_leaves_no_temp_file(self, tmp_path):
        target = tmp_path / "ca.crt"
        target.write_bytes(b"old")
        write_file_atomic(target, b"new", 0o644)

        assert target.read_bytes() == b"new"
        assert stat.S_IMODE(target.stat().st_mode) == 0o644
        assert [p.name for p in tmp_path.iterdir()] == ["ca.crt"]

    def test_does_not_use_another_writers_temp_file(self, tmp_path):
        """Writers sharing a PKI directory each get their own temp file."""
        target = tmp_path / "ca.crt"
        other = tmp_path / ".ca.crt.tmp"
        other.write_bytes(b"half written by another container")
        write_file_atomic(target, b"new", 0o644)

        assert other.read_bytes() == b"half written by another container"

    def test_flushes_the_file_and_then_the_directory(self, tmp_path, monkeypatch):
        """Without both, a power cut can leave the name pointing at an empty file."""
        import os

        synced = []
        real_fsync = os.fsync

        def recording_fsync(fd):
            synced.append(stat.S_ISDIR(os.fstat(fd).st_mode))
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", recording_fsync)
        write_file_atomic(tmp_path / "allocations.json", b"{}", 0o644)

        assert synced == [False, True]


class TestWriteSecret:
    """write_secret's defining property: 0600 with no wider-perms window."""

    def test_new_file_created_0600(self, tmp_path):
        target = tmp_path / "secret.txt"
        write_secret(target, "hunter2")
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert target.read_text(encoding="utf-8") == "hunter2"

    def test_preexisting_wider_perms_tightened(self, tmp_path):
        """A pre-existing 0644 file must end up 0600 (the fchmod path)."""
        target = tmp_path / "secret.txt"
        target.write_text("old", encoding="utf-8")
        target.chmod(0o644)
        write_secret(target, "new-secret")
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert target.read_text(encoding="utf-8") == "new-secret"


class TestRun:
    """Tests for the run() command helper."""

    @pytest.mark.parametrize("cmd", ["echo hello", "iptables -N CULVERT_FWD; id", ""])
    def test_a_shell_string_is_refused(self, cmd):
        """Only a shell could split a string, and run() never starts one."""
        with pytest.raises(TypeError, match="argv list"):
            run(cmd)

    def test_runs_list_command(self):
        """List commands are passed directly."""
        result = run(["echo", "world"], capture=True)
        assert result.stdout.strip() == "world"

    def test_shell_syntax_in_an_argument_stays_literal(self, tmp_path):
        """A config value holding `;` or `$( )` reaches the program as one argument."""
        marker = tmp_path / "ran"
        result = run(["echo", f"10.8.3.0/24; touch {marker}"], capture=True)
        assert result.stdout.strip() == f"10.8.3.0/24; touch {marker}"
        assert not marker.exists()

    def test_runs_in_cwd_with_env(self, tmp_path):
        """cwd and env reach the child, as Easy-RSA's calls need."""
        result = run(
            ["sh", "-c", 'echo "$PWD $PROBE"'],
            capture=True,
            cwd=tmp_path,
            env={"PROBE": "set", "PATH": "/usr/bin:/bin"},
        )
        assert result.stdout.strip() == f"{tmp_path} set"

    @pytest.mark.parametrize(("check", "raises"), [(True, True), (False, False)])
    def test_check_decides_whether_failure_raises(self, check, raises):
        """check=True raises CalledProcessError, check=False returns the code."""
        if raises:
            with pytest.raises(subprocess.CalledProcessError):
                run(["false"], check=check)
        else:
            assert run(["false"], check=check).returncode != 0

    def test_capture_false_returns_no_output(self):
        """Without capture, stdout is None."""
        result = run(["true"], capture=False)
        assert result.stdout is None

    def test_captures_stderr(self):
        """Captures stderr from failing commands."""
        result = run(["sh", "-c", "echo err >&2; false"], check=False, capture=True)
        assert "err" in result.stderr


class TestSetupDirectories:
    """Tests for directory creation."""

    def test_creates_all_directories(self, tmp_path):
        """All required directories are created."""

        class FakeCfg:
            pki_dir = tmp_path / "pki"
            ccd_dir = tmp_path / "ccd"
            log_dir = tmp_path / "log"
            run_dir = tmp_path / "run"

        setup_directories(FakeCfg())

        assert FakeCfg.pki_dir.exists()
        assert (FakeCfg.pki_dir / "issued").exists()
        assert (FakeCfg.pki_dir / "private").exists()
        assert (FakeCfg.pki_dir / "reqs").exists()
        assert FakeCfg.ccd_dir.exists()
        assert FakeCfg.log_dir.exists()
        assert FakeCfg.run_dir.exists()

    def test_idempotent(self, tmp_path):
        """Calling twice does not fail."""

        class FakeCfg:
            pki_dir = tmp_path / "pki"
            ccd_dir = tmp_path / "ccd"
            log_dir = tmp_path / "log"
            run_dir = tmp_path / "run"

        setup_directories(FakeCfg())
        setup_directories(FakeCfg())  # Second call should not raise


@pytest.mark.skipif(shutil.which("logrotate") is None, reason="needs logrotate")
class TestLogRotation:
    """PID 1 is Python with no cron, so culvert runs logrotate itself."""

    def test_rotates_while_the_writer_keeps_its_file_open(self, tmp_path):
        """OpenVPN and the daemons hold an O_APPEND fd that is never reopened."""
        from lib.process import rotate_logs, setup_log_rotation

        cfg = SimpleNamespace(log_dir=tmp_path)
        conf, state = setup_log_rotation(cfg, conf_path=tmp_path / "logrotate.conf")
        log = tmp_path / "openvpn.log"
        status = tmp_path / "status.log"
        status.write_text("CLIENT_LIST\talice\n")
        with log.open("ab") as writer:
            writer.write(b"before rotation\n")
            writer.flush()
            assert rotate_logs(conf, state, force=True)
            writer.write(b"after rotation\n")

        assert (tmp_path / "openvpn.log.1").read_bytes() == b"before rotation\n"
        assert log.read_bytes() == b"after rotation\n"
        assert status.read_text() == "CLIENT_LIST\talice\n"
        assert not (tmp_path / "status.log.1").exists()

    def test_the_schedule_runs_logrotate(self, tmp_path):
        from lib.process import setup_log_rotation, start_log_rotation

        cfg = SimpleNamespace(log_dir=tmp_path)
        conf, state = setup_log_rotation(cfg, conf_path=tmp_path / "logrotate.conf")
        (tmp_path / "openvpn.log").write_text("line\n")

        stop = start_log_rotation(conf, state, interval=0.05)
        try:
            deadline = time.monotonic() + 10
            while not state.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
        finally:
            stop.set()
        assert state.exists(), "logrotate never ran, so no state file was written"


class TestSetupScripts:
    """Tests for script permission setup."""

    def test_makes_existing_scripts_executable(self, tmp_path):
        """Existing scripts get 0o755 permissions."""
        scripts_dir = tmp_path / "scripts"
        scripts_dir.mkdir()
        connect = scripts_dir / "client-connect.sh"
        connect.write_text("#!/bin/bash\n")
        connect.chmod(0o644)

        class FakeCfg:
            scripts_dir = None

        FakeCfg.scripts_dir = scripts_dir

        setup_scripts(FakeCfg())
        assert connect.stat().st_mode & 0o755 == 0o755

    def test_ignores_missing_scripts(self, tmp_path):
        """Missing scripts don't cause errors."""

        class FakeCfg:
            scripts_dir = tmp_path / "empty_scripts"

        FakeCfg.scripts_dir.mkdir()
        setup_scripts(FakeCfg())  # Should not raise


class TestProcessManager:
    """Tests for ProcessManager lifecycle."""

    def test_start_tracks_process(self, manager):
        """Started processes are tracked in the processes dict."""
        proc = manager.start("test-sleep", ["sleep", "60"], daemon=True)
        assert proc is not None
        assert "test-sleep" in manager.processes

    def test_start_returns_none_on_bad_command(self, manager):
        """Invalid commands return None."""
        proc = manager.start("bad", ["/nonexistent/binary/xyz123"], daemon=True)
        assert proc is None

    def test_shutdown_requested_flag(self, manager):
        """shutdown_requested starts as False."""
        assert manager.shutdown_requested is False


class TestUnhealthy:
    """unhealthy() names every child that never started or has since exited."""

    def test_running_children_are_healthy(self, manager):
        manager.start("openvpn-udp", ["sleep", "30"])
        manager.start("stunnel", ["sleep", "30"], daemon=True)
        assert manager.unhealthy() == []

    def test_an_exited_child_is_named(self, manager):
        manager.start("openvpn-udp", ["sleep", "30"])
        quick = manager.start("wstunnel", ["true"], daemon=True)
        quick.wait(timeout=10)
        assert manager.unhealthy() == ["wstunnel"]

    def test_a_failed_start_is_named(self, manager):
        manager.start("oauth2-udp", ["/nonexistent/binary/xyz123"], daemon=True)
        assert manager.unhealthy() == ["oauth2-udp"]

    def test_a_later_good_start_clears_the_failure(self, manager):
        manager.start("stunnel", ["/nonexistent/binary/xyz123"], daemon=True)
        manager.start("stunnel", ["sleep", "30"], daemon=True)
        assert manager.unhealthy() == []


class TestDaemonLogs:
    """A daemon's output goes to a file, never an unread pipe that blocks it."""

    def test_output_lands_in_a_log_readable_only_by_the_group(self, manager, tmp_path):
        manager.config = SimpleNamespace(log_dir=tmp_path, protocol="openvpn")
        proc = manager.start("echoer", ["sh", "-c", "echo hello"], daemon=True)
        assert proc is not None
        proc.wait(timeout=10)

        log = tmp_path / "echoer.log"
        assert log.read_text(encoding="utf-8") == "hello\n"
        assert stat.S_IMODE(log.stat().st_mode) == 0o640

    def test_unopenable_log_still_starts_the_daemon(self, manager, tmp_path):
        manager.config = SimpleNamespace(
            log_dir=tmp_path / "absent", protocol="openvpn"
        )
        proc = manager.start("quiet", ["true"], daemon=True)
        assert proc is not None
        assert proc.wait(timeout=10) == 0
        assert not (tmp_path / "absent").exists()


class TestLogMode:
    """log_mode decides where every child's output goes, daemon or not."""

    @pytest.mark.parametrize(
        ("mode", "daemon", "on_stdout", "in_file"),
        [
            pytest.param("file", True, False, True, id="file-daemon"),
            # Not a daemon: OpenVPN's own log-append writes its file.
            pytest.param("file", False, True, False, id="file-main"),
            pytest.param("stdout", True, True, False, id="stdout-daemon"),
            pytest.param("stdout", False, True, False, id="stdout-main"),
            pytest.param("both", True, True, True, id="both-daemon"),
            pytest.param("both", False, True, True, id="both-main"),
        ],
    )
    def test_a_childs_output_goes_where_it_says(
        self, manager, tmp_path, capfd, mode, daemon, on_stdout, in_file
    ):
        manager.config = SimpleNamespace(
            log_dir=tmp_path, log_mode=mode, protocol="openvpn"
        )
        script = ["sh", "-c", "printf 'CHILD-%s\\n' LINE"]

        proc = manager.start("echoer", script, daemon=daemon)
        proc.wait(timeout=10)
        manager.flush_output()

        assert ("CHILD-LINE" in capfd.readouterr().out) is on_stdout
        log = tmp_path / "echoer.log"
        written = log.read_text(encoding="utf-8") if log.exists() else ""
        assert ("CHILD-LINE" in written) is in_file

    def test_a_named_log_takes_the_output(self, manager, tmp_path):
        manager.config = SimpleNamespace(
            log_dir=tmp_path, log_mode="both", protocol="openvpn"
        )

        proc = manager.start("openvpn-udp", ["echo", "up"], log_file="openvpn.log")
        proc.wait(timeout=10)
        manager.flush_output()

        assert (tmp_path / "openvpn.log").read_text(encoding="utf-8") == "up\n"


class TestRestart:
    """A child that dies is started again alone, and not for ever."""

    @pytest.fixture(autouse=True)
    def quick(self, monkeypatch):
        import lib.process

        monkeypatch.setattr(lib.process, "RESTART_FIRST_SECONDS", 0.05)

    @staticmethod
    def _supervise(manager, until, seconds=10):
        deadline = time.monotonic() + seconds
        while not until():
            assert time.monotonic() < deadline, manager.unhealthy()
            manager.check_children()
            time.sleep(0.01)

    @pytest.mark.parametrize("exit_code", [0, 3])
    def test_a_dead_child_is_restarted_alone_and_counted(
        self, manager, tmp_path, exit_code
    ):
        steady = manager.start("openvpn-udp", ["sleep", "30"])
        once = tmp_path / "died"
        script = f"test -e {once} && exec sleep 30; touch {once}; exit {exit_code}"
        dead = manager.start("openvpn-tcp", ["sh", "-c", script], daemon=True)
        dead.wait(timeout=10)

        manager.check_children()
        # Down until the wait before its restart is over.
        assert manager.unhealthy() == ["openvpn-tcp"]
        self._supervise(manager, lambda: not manager.unhealthy())

        assert manager.processes["openvpn-tcp"].pid != dead.pid
        assert manager.processes["openvpn-udp"] is steady
        assert manager.restarts == {"openvpn-tcp": 1}

    @pytest.mark.parametrize(
        ("script", "essential", "cleared"),
        [
            ("kill -KILL $$", True, ["tun0"]),
            ("exit 3", True, []),
            ("exit 3", False, ["tun0"]),
            ("exit 0", False, ["tun0"]),
        ],
        ids=["killed", "exits", "optional-exits", "optional-exits-cleanly"],
    )
    def test_what_a_dead_child_left_behind_is_cleared(
        self, manager, script, essential, cleared
    ):
        """An essential child that exits by itself has tidied up after itself."""
        calls: list[str] = []
        child = manager.start(
            "openvpn-udp",
            ["sh", "-c", script],
            on_kill=lambda: calls.append("tun0"),
            essential=essential,
        )
        child.wait(timeout=10)

        manager.check_children()

        assert calls == cleared

    def test_a_death_is_cleared_up_once_however_often_the_restart_fails(
        self, manager, tmp_path
    ):
        calls: list[str] = []
        command = tmp_path / "child"
        command.write_text("#!/bin/sh\nkill -KILL $$\n")
        command.chmod(0o755)
        child = manager.start(
            "openvpn-udp", [str(command)], on_kill=lambda: calls.append("tun0")
        )
        child.wait(timeout=10)
        command.unlink()

        self._supervise(manager, lambda: manager.restarts.get("openvpn-udp", 0) == 2)
        manager.check_children()

        assert calls == ["tun0"]

    @pytest.mark.parametrize("gone", [False, True], ids=["exits", "cannot-start"])
    def test_a_child_that_keeps_dying_ends_the_server(
        self, manager, monkeypatch, tmp_path, gone
    ):
        import lib.process

        monkeypatch.setattr(lib.process, "RESTART_LIMIT", 2)
        steady = manager.start("openvpn-udp", ["sleep", "30"])
        script = tmp_path / "stunnel"
        script.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        script.chmod(0o755)
        manager.start("stunnel", [str(script)], daemon=True).wait(timeout=10)
        if gone:
            script.unlink()

        with pytest.raises(SystemExit) as stopped:
            self._supervise(manager, lambda: False)

        assert stopped.value.code == 1
        assert manager.restarts == {"stunnel": 2}
        assert steady.poll() is not None

    @pytest.mark.parametrize(
        "cmd", [["false"], ["/nonexistent/helper"]], ids=["exits", "cannot-start"]
    )
    def test_a_child_the_server_runs_without_never_ends_it(
        self, manager, monkeypatch, cmd
    ):
        import lib.process

        monkeypatch.setattr(lib.process, "RESTART_LIMIT", 2)
        monkeypatch.setattr(lib.process, "RESTART_MAX_SECONDS", 0.05)
        steady = manager.start("openvpn-udp", ["sleep", "30"])
        manager.start("oauth2-udp", cmd, daemon=True, essential=False)

        self._supervise(manager, lambda: manager.restarts.get("oauth2-udp", 0) > 4)

        assert steady.poll() is None
        assert manager.unhealthy() == []

    def test_a_child_past_the_limit_that_stays_is_reported_once(
        self, manager, monkeypatch
    ):
        import lib.process

        monkeypatch.setattr(lib.process, "RESTART_LIMIT", 2)
        monkeypatch.setattr(lib.process, "RESTART_MAX_SECONDS", 0.05)
        lines = io.StringIO()
        sink = logger.add(lines, level="DEBUG", format="{level}|{message}")
        manager.start("oauth2-udp", ["sh", "-c", "exit 7"], essential=False)

        self._supervise(manager, lambda: manager.restarts.get("oauth2-udp", 0) > 5)
        logger.remove(sink)

        errors = [
            line for line in lines.getvalue().splitlines() if line.startswith("ERROR|")
        ]
        # The two deaths within the limit, then one line for the rest.
        assert len(errors) == 3
        assert "exit code 7" in errors[-1]
        assert "for as long as it takes" in errors[-1]

    def test_a_clean_up_that_raises_leaves_the_supervisor_running(self, manager):
        def read_only() -> None:
            raise OSError(30, "Read-only file system")

        steady = manager.start("openvpn-udp", ["sleep", "30"])
        once = manager.start(
            "oauth2-udp", ["false"], on_kill=read_only, essential=False
        )
        once.wait(timeout=10)

        self._supervise(manager, lambda: manager.restarts.get("oauth2-udp", 0) > 0)

        assert steady.poll() is None

    def test_a_child_added_while_health_is_read_does_not_break_it(self, manager):
        """The probes read on the server's thread while the supervisor starts."""
        child = manager.start("stunnel", ["sleep", "30"])
        polled = child.poll

        def poll_as_another_starts() -> int | None:
            manager.processes.setdefault("wstunnel", child)
            return polled()

        child.poll = poll_as_another_starts

        assert manager.unhealthy() == []

    def test_deaths_outside_the_window_are_forgotten(self, manager, monkeypatch):
        import lib.process

        monkeypatch.setattr(lib.process, "RESTART_LIMIT", 1)
        monkeypatch.setattr(lib.process, "RESTART_WINDOW_SECONDS", 0.2)
        manager.start("wstunnel", ["sleep", "30"], daemon=True)

        for restarted in (1, 2):
            time.sleep(0.3)
            manager.processes["wstunnel"].kill()
            manager.processes["wstunnel"].wait()
            self._supervise(manager, lambda: not manager.unhealthy())
            assert manager.restarts == {"wstunnel": restarted}

    def test_nothing_is_restarted_during_a_shutdown(self, manager):
        dead = manager.start("stunnel", ["true"], daemon=True)
        dead.wait(timeout=10)
        manager.shutdown_requested = True

        manager.check_children()
        time.sleep(0.1)
        manager.check_children()

        assert manager.processes["stunnel"] is dead

    @pytest.mark.parametrize(
        ("deaths", "seconds"), [(1, 1), (2, 2), (3, 4), (5, 16), (6, 30), (40, 30)]
    )
    def test_the_wait_doubles_up_to_half_a_minute(self, monkeypatch, deaths, seconds):
        import lib.process

        monkeypatch.setattr(lib.process, "RESTART_FIRST_SECONDS", 1)

        assert lib.process.restart_delay(deaths) == seconds


class TestShutdown:
    """Shutdown stops every child and exits with the code the caller chose."""

    def test_children_are_stopped_and_the_code_is_returned(self, manager):
        from lib.health import health

        proc = manager.start("sleeper", ["sleep", "30"])
        health.set_ready(True)
        with pytest.raises(SystemExit) as exc_info:
            manager.shutdown(3)

        assert exc_info.value.code == 3
        assert proc.poll() == -signal.SIGTERM
        assert health.is_ready() is False

    def test_a_child_that_refuses_signals_does_not_stop_the_rest(self, manager):
        """OpenVPN runs as nobody, so without KILL every signal to it is refused."""

        class Refuses:
            pid = 1
            returncode = None

            def poll(self):
                return None

            def send_signal(self, sig):
                raise PermissionError(1, "Operation not permitted")

            def wait(self, timeout):
                raise subprocess.TimeoutExpired("openvpn", timeout)

        manager.stop_timeout = 2
        # Named as stunnel, so the SIGHUP below is refused too.
        manager.processes["stunnel"] = Refuses()
        proc = manager.start("sleeper", ["sleep", "30"])
        manager._reload_handler(signal.SIGHUP, None)
        with pytest.raises(SystemExit) as exc_info:
            manager.shutdown(0)

        del manager.processes["stunnel"]
        assert exc_info.value.code == 0
        assert proc.poll() == -signal.SIGTERM

    def test_sigterm_handler_shuts_down_cleanly(self, manager):
        proc = manager.start("sleeper", ["sleep", "30"])
        with pytest.raises(SystemExit) as exc_info:
            manager._signal_handler(signal.SIGTERM, None)

        assert exc_info.value.code == 0
        assert manager.shutdown_requested is True
        assert proc.poll() is not None

    @pytest.mark.parametrize(
        ("name", "receives"),
        [
            # As nobody it can't reopen its config, so a SIGHUP ends it.
            ("openvpn-udp", False),
            ("openvpn-https", False),
            ("stunnel", True),
            # No SIGHUP handler, so the signal would kill it.
            ("wstunnel", False),
            ("oauth2-udp", False),
        ],
    )
    def test_sighup_reaches_only_children_that_reload(self, manager, name, receives):
        proc = manager.start(name, ["sleep", "30"])
        manager._reload_handler(signal.SIGHUP, None)
        if receives:
            assert proc.wait(timeout=10) == -signal.SIGHUP
        else:
            with pytest.raises(subprocess.TimeoutExpired):
                proc.wait(timeout=1)

    def test_sighup_checks_for_new_revocations(self, manager):
        checked = threading.Event()
        manager.end_revoked = checked.set

        manager._reload_handler(signal.SIGHUP, None)

        assert checked.wait(timeout=10)


class TestDrain:
    """SIGTERM drops readiness, gives load balancers time, then stops the children.

    Stopping at once lets a load balancer that has not yet seen readiness drop
    send a client to a server that is already gone.
    """

    @staticmethod
    def _draining(manager, drain_seconds, connected):
        """Record, at each count, whether the child is up and the pod is ready."""
        from lib.health import health

        manager.config = SimpleNamespace(
            drain_seconds=drain_seconds, protocol="openvpn"
        )
        child = manager.start("openvpn-udp", ["sleep", "30"])
        seen = []

        def count():
            seen.append((child.poll() is None, health.is_ready()))
            return connected

        health.set_ready(True)
        return child, seen, count

    def test_children_serve_through_the_drain_while_clients_are_connected(
        self, manager
    ):
        child, seen, count = self._draining(manager, drain_seconds=2, connected=3)

        started = time.monotonic()
        with pytest.raises(SystemExit):
            manager._signal_handler(signal.SIGTERM, None, count_connected=count)

        assert time.monotonic() - started >= 2
        assert seen and all(alive and not ready for alive, ready in seen)
        assert child.poll() is not None

    def test_the_drain_ends_once_no_client_is_connected(self, manager):
        _, seen, count = self._draining(manager, drain_seconds=30, connected=0)

        started = time.monotonic()
        with pytest.raises(SystemExit):
            manager._signal_handler(signal.SIGTERM, None, count_connected=count)

        assert time.monotonic() - started < 10
        assert len(seen) == 1

    def test_a_second_signal_stops_without_finishing_the_drain(self, manager):
        child, _, count = self._draining(manager, drain_seconds=30, connected=3)

        def second_signal():
            count()
            manager._signal_handler(signal.SIGTERM, None)
            return 3

        started = time.monotonic()
        with pytest.raises(SystemExit):
            manager._signal_handler(signal.SIGTERM, None, count_connected=second_signal)

        assert time.monotonic() - started < 10
        assert child.poll() is not None

    def test_children_share_one_stop_deadline(self, manager):
        """Sequential per-child timeouts outlast a 30 second grace period."""
        manager.stop_timeout = 1
        for name in ("openvpn-udp", "openvpn-tcp", "stunnel"):
            manager.start(name, ["sh", "-c", "trap '' TERM; sleep 30"])
        time.sleep(0.2)

        started = time.monotonic()
        with pytest.raises(SystemExit):
            manager.shutdown()

        assert time.monotonic() - started < 3
        assert all(
            proc.poll() == -signal.SIGKILL for proc in manager.processes.values()
        )
