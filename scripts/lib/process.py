#  Project:      culvert
#  File:         process.py
#  Purpose:      Process management, signal handling, and shell command helpers
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Process management for culvert container.

Provides ProcessManager for supervised child processes with graceful
shutdown, plus the run() command helper and directory/
log rotation setup functions.
"""

import fcntl
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Generator, Iterable
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, NoReturn

from scalo.logger import logger

# Inside the deployment contract's 30 s termination grace period: the drain
# (CULVERT_DRAIN_SECONDS, 10 by default) and then this long for children to exit.
CHILD_STOP_SECONDS = 15
DRAIN_POLL_SECONDS = 1.0

# Children with a SIGHUP reload. Any other child dies of the signal.
RELOADS_ON_SIGHUP = frozenset({"stunnel"})

# A child that dies is started again, waiting twice as long after each death.
RESTART_FIRST_SECONDS = 1
RESTART_MAX_SECONDS = 30
# An essential child dying more often than this inside the window ends the
# container, so its restart policy takes over.
RESTART_LIMIT = 5
RESTART_WINDOW_SECONDS = 300
SUPERVISE_SECONDS = 0.5


def restart_delay(deaths: int) -> float:
    """Seconds to wait before starting a child that has died this often lately."""
    return min(RESTART_FIRST_SECONDS * 2 ** (deaths - 1), RESTART_MAX_SECONDS)


def _tee(source: BinaryIO, log: BinaryIO | None) -> None:
    """Copy a child's output to stdout and its log until the child closes it."""
    with source:
        for line in iter(lambda: source.readline(65536), b""):
            for sink in (sys.stdout.buffer, log):
                if sink is None:
                    continue
                # A full disk or a closed stream must not stop the pipe being
                # read, or the child blocks on it.
                try:
                    sink.write(line)
                    sink.flush()
                except OSError, ValueError:
                    pass


def run(
    cmd: list[str],
    check: bool = True,
    capture: bool = False,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    stdin_text: str | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess:
    """Run a command from its argv, never through a shell.

    Raises:
        TypeError: cmd is a string, which only a shell could split.

    """
    if isinstance(cmd, str):
        raise TypeError(f"run() takes an argv list, not a shell string: {cmd!r}")
    return subprocess.run(
        cmd,
        check=check,
        capture_output=capture,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=cwd,
        env=env,
        input=stdin_text,
        timeout=timeout,
    )


def wg_show(*field: str, timeout: float | None = None) -> subprocess.CompletedProcess:
    """Run `wg show wg0`, for the whole interface or one field of it."""
    return run(
        ["wg", "show", "wg0", *field], check=False, capture=True, timeout=timeout
    )


def read_or_none(path: Path) -> bytes | None:
    """Return a file's bytes, or None when it can't be read."""
    try:
        return path.read_bytes()
    except OSError:
        return None


def write_secret(path: Path | str, content: str) -> None:
    """Write secret material with 0600 permissions from creation.

    A plain write_text()-then-chmod() leaves the file readable at the
    default umask between the two calls. Opening with mode 0o600 (and
    fchmod for pre-existing files) closes that window.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)


@contextmanager
def exclusive_lock(lock_path: Path) -> Generator[None]:
    """Hold an exclusive flock on lock_path, across processes and threads."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file, fcntl.LOCK_UN)


def write_file_atomic(path: Path, data: bytes, mode: int) -> None:
    """Replace path with data, readable only by this user until it is complete.

    The content goes to a private temp file beside path and is renamed over it, so
    a reader never sees a partial file, a private key is never wider than 0600
    while it is written, and two writers sharing the directory never share a temp
    file. The final mode is applied before the rename. The file is flushed before
    the rename and the directory after it, so a crash leaves the old file or the
    new one, never an empty one.
    """
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def snapshot_files(paths: Iterable[Path]) -> dict[Path, tuple[bytes, int] | None]:
    """Record each file's content and mode, or None where it does not exist."""
    saved: dict[Path, tuple[bytes, int] | None] = {}
    for path in paths:
        try:
            saved[path] = (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
        except FileNotFoundError:
            saved[path] = None
    return saved


def restore_files(saved: dict[Path, tuple[bytes, int] | None]) -> None:
    """Put back every file snapshot_files recorded, and remove those it did not find."""
    for path, before in saved.items():
        if before is None:
            path.unlink(missing_ok=True)
        else:
            write_file_atomic(path, *before)


def setup_directories(cfg) -> None:
    """Create required directories."""
    logger.info("Setting up directories...")

    run_dir = getattr(cfg, "run_dir", Path("/run/vpn"))
    dirs = [
        cfg.pki_dir,
        cfg.pki_dir / "issued",
        cfg.pki_dir / "private",
        cfg.pki_dir / "reqs",
        cfg.ccd_dir,
        cfg.log_dir,
        run_dir,
    ]

    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)

    # Management/OAuth2 unix sockets live here - root-only so no other
    # in-container user can drive the unauthenticated management API.
    run_dir.chmod(0o700)


# logrotate rotates daily or past maxsize, so an hourly check holds the size cap.
LOG_ROTATION_INTERVAL_SECONDS = 3600


def setup_log_rotation(
    cfg, conf_path: Path = Path("/etc/logrotate.d/vpn")
) -> tuple[Path, Path]:
    """Write the logrotate config for the server's logs, returning it and its state.

    copytruncate, because OpenVPN, stunnel and the daemon logs keep an O_APPEND
    descriptor open and never reopen it.
    """
    log_dir = Path(cfg.log_dir)
    logs = " ".join(
        str(log_dir / name)
        for name in ("openvpn*.log", "stunnel.log", "wstunnel.log", "oauth2-*.log")
    )
    conf_path.write_text(
        f"""{logs} {{
    daily
    maxsize 100M
    rotate 7
    compress
    delaycompress
    copytruncate
    notifempty
    missingok
}}
"""
    )
    logger.info("Log rotation configured (daily or past 100M, 7 kept)")
    return conf_path, log_dir / "logrotate.status"


def rotate_logs(conf_path: Path, state_path: Path, force: bool = False) -> bool:
    """Run logrotate once over conf_path. True when it exited cleanly."""
    cmd = ["logrotate", "--state", str(state_path), str(conf_path)]
    if force:
        cmd.insert(1, "--force")
    try:
        result = run(cmd, check=False, capture=True)
    except FileNotFoundError:
        logger.error("logrotate is not installed, so the server logs grow unbounded")
        return False
    if result.returncode != 0:
        logger.warning(f"logrotate failed: {result.stderr.strip()}")
    return result.returncode == 0


def start_log_rotation(
    conf_path: Path,
    state_path: Path,
    interval: float = LOG_ROTATION_INTERVAL_SECONDS,
) -> threading.Event:
    """Run logrotate on a schedule in a daemon thread, since no cron runs here.

    Returns:
        An event that stops the schedule once set.

    """
    stop = threading.Event()

    def rotate_loop() -> None:
        rotate_logs(conf_path, state_path)
        while not stop.wait(interval):
            rotate_logs(conf_path, state_path)

    threading.Thread(target=rotate_loop, daemon=True, name="logrotate").start()
    return stop


def setup_scripts(cfg) -> None:
    """Make operator-supplied client-connect hooks executable.

    Culvert ships no client-connect hooks. This exists for the operator who mounts
    their own at the documented paths, so they do not have to get the mode right in
    their image or volume as well as uncommenting the server config lines.
    """
    scripts = [
        cfg.scripts_dir / "client-connect.sh",
        cfg.scripts_dir / "client-disconnect.sh",
    ]

    for script in scripts:
        if script.exists():
            script.chmod(0o755)
            logger.info(f"Made hook script executable: {script}")


def clear_openvpn_status() -> None:
    """Delete an earlier run's status files, so its sessions count nowhere."""
    from lib.metrics import OPENVPN_STATUS_FILES

    for path in OPENVPN_STATUS_FILES:
        Path(path).unlink(missing_ok=True)


def connected_clients() -> int:
    """Count OpenVPN sessions in the status files and recently active WireGuard peers."""
    from lib.metrics import (
        OPENVPN_STATUS_FILES,
        collect_openvpn_status,
        parse_wg_handshakes,
    )
    from lib.wireguard import PEER_ACTIVE_SECONDS

    total = 0
    for path, listener in OPENVPN_STATUS_FILES.items():
        status = collect_openvpn_status(path, listener)
        if status is not None:
            total += status.client_count
    try:
        shown = wg_show("latest-handshakes")
    except FileNotFoundError:
        return total
    if shown.returncode == 0:
        now = time.time()
        total += sum(
            1
            for handshake in parse_wg_handshakes(shown.stdout).values()
            if handshake.timestamp and now - handshake.timestamp <= PEER_ACTIVE_SECONDS
        )
    return total


class ProcessManager:
    """Manages VPN child processes with proper signal handling."""

    def __init__(self):
        """Start with no children and install the shutdown signal handlers."""
        self.processes: dict[str, subprocess.Popen] = {}
        self.shutdown_requested = False
        self.failed_starts: dict[str, str] = {}
        self.config = None
        self.stop_timeout = CHILD_STOP_SECONDS
        # The server sets it to end the sessions a changed CRL revokes.
        self.end_revoked: Callable[[], None] | None = None
        # Restarts so far by child, which the metrics read.
        self.restarts: dict[str, int] = {}
        self._daemon_logs: dict[str, BinaryIO] = {}
        self._tees: dict[str, threading.Thread] = {}
        # What each child was started with, when it last died, and when it is
        # due to be started again.
        self._commands: dict[
            str, tuple[list[str], bool, str, Callable[[], None] | None]
        ] = {}
        # Children the server runs without, and how often each has died since it
        # last stayed up for a whole restart window.
        self._optional: set[str] = set()
        self._died_in_a_row: dict[str, int] = {}
        self._deaths: dict[str, list[float]] = {}
        self._restart_at: dict[str, float] = {}
        self._setup_signal_handlers()

    def _setup_signal_handlers(self) -> None:
        """Install handlers for SIGTERM and SIGINT."""
        signal.signal(signal.SIGTERM, self._signal_handler)
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGHUP, self._reload_handler)

    def _signal_handler(
        self,
        signum: int,
        frame,  # noqa: V107 - signal.signal passes the frame
        count_connected: Callable[[], int] | None = None,
    ) -> None:
        """Drain, then shut down. A second signal skips what is left of the drain."""
        sig_name = signal.Signals(signum).name
        if self.shutdown_requested:
            logger.info(f"Received {sig_name} again, stopping now", signal=sig_name)
            self.shutdown()
        logger.info(f"Received {sig_name}, draining before shutdown", signal=sig_name)
        self.shutdown_requested = True
        self.drain(count_connected or connected_clients)
        self.shutdown()

    def drain(self, count_connected: Callable[[], int]) -> None:
        """Drop readiness, then serve connected clients for drain_seconds.

        The wait is for load balancers to see readiness drop and send new
        clients elsewhere. It ends early once no client is connected.
        """
        from lib.health import health

        health.set_ready(False)
        seconds = getattr(self.config, "drain_seconds", 0)
        deadline = time.monotonic() + seconds
        while (remaining := deadline - time.monotonic()) > 0:
            connected = count_connected()
            if connected == 0:
                logger.info("No clients connected, drain finished")
                return
            logger.info("Draining", clients=connected, seconds_left=round(remaining))
            time.sleep(min(DRAIN_POLL_SECONDS, remaining))
        logger.info("Drain period over")

    @staticmethod
    def _send(name: str, proc: subprocess.Popen, sig: signal.Signals) -> bool:
        """Signal a child. A refusal is logged, so the others still get theirs."""
        logger.info(f"Sending {sig.name} to {name}", pid=proc.pid)
        try:
            proc.send_signal(sig)
        except PermissionError:
            logger.error(
                f"Not allowed to signal {name}: it runs as another user, so the"
                " container needs the KILL capability",
                pid=proc.pid,
            )
            return False
        return True

    def _reload_handler(self, signum: int, frame) -> None:  # noqa: V107 - signal.signal passes the frame
        """Check the CRL for new revocations on SIGHUP, and reload stunnel.

        OpenVPN is never sent it: running as nobody it can't reopen its config,
        so a SIGHUP ends it.
        """
        logger.info("Received SIGHUP, checking the CRL for new revocations")
        if self.end_revoked:
            # Off the main thread, which is the one waiting on the server.
            threading.Thread(target=self.end_revoked, daemon=True).start()
        for name, proc in self.processes.items():
            if name in RELOADS_ON_SIGHUP and proc.poll() is None:
                self._send(name, proc, signal.SIGHUP)

    def end_all_sessions(self, name: str) -> bool:
        """Soft-restart an OpenVPN listener, so each of its clients reconnects.

        SIGUSR1 keeps the config it holds, and re-reads the CRL. False where the
        signal isn't allowed.
        """
        return self._send(name, self.processes[name], signal.SIGUSR1)

    def supervise(self) -> NoReturn:
        """Keep every child running until a signal's handler ends the process."""
        while True:
            self.check_children()
            time.sleep(SUPERVISE_SECONDS)

    def check_children(self) -> None:
        """Start again each child that is down and has waited long enough.

        A child is restarted alone, so the other tunnels stay up. Exits non-zero
        once one essential child has died too often inside the window.
        """
        if self.shutdown_requested:
            return
        now = time.monotonic()
        for name, (cmd, daemon, log_file, on_kill) in list(self._commands.items()):
            proc = self.processes.get(name)
            failed = name in self.failed_starts
            if not failed and proc and proc.poll() is None:
                continue
            due = self._restart_at.get(name)
            if due is None:
                # A negative code is a signal, so the child tidied nothing up.
                # An optional child may crash with any code and tidy nothing.
                # One that failed to start left nothing since its last death.
                optional = name in self._optional
                swept = failed or proc is None
                if on_kill and not swept and ((proc.poll() or 0) < 0 or optional):
                    # Whatever it raises, the other tunnels need the supervisor.
                    try:
                        on_kill()
                    except Exception as e:
                        logger.error(f"Could not clean up after {name}: {e}")
                self._schedule_restart(name, now)
            elif now >= due:
                del self._restart_at[name]
                self.restarts[name] = self.restarts.get(name, 0) + 1
                essential = name not in self._optional
                self.start(name, cmd, daemon, log_file, on_kill, essential)

    def _schedule_restart(self, name: str, now: float) -> None:
        """Count one death of a child, and set when it is started again."""
        deaths = [
            died
            for died in self._deaths.get(name, [])
            if now - died < RESTART_WINDOW_SECONDS
        ]
        deaths.append(now)
        self._deaths[name] = deaths
        proc = self.processes.get(name)
        how = self.failed_starts.get(name) or f"exit code {proc and proc.poll()}"
        if len(deaths) > RESTART_LIMIT and name not in self._optional:
            logger.error(
                f"{name} is down ({how}), the {len(deaths)}th time in"
                f" {RESTART_WINDOW_SECONDS} s. Ending the server."
            )
            self.shutdown(1)
        delay = restart_delay(len(deaths))
        self._restart_at[name] = now + delay
        # Slow deaths can stay under the limit in every window, so count the run.
        in_a_row = self._died_in_a_row.get(name, 0) + 1 if len(deaths) > 1 else 1
        self._died_in_a_row[name] = in_a_row
        again = f"{name} is down ({how}), starting it again in {delay} s"
        if name not in self._optional or in_a_row <= RESTART_LIMIT:
            logger.error(again)
        elif in_a_row == RESTART_LIMIT + 1:
            logger.error(
                f"{name} is down ({how}), {in_a_row} times in a row. It is restarted"
                " for as long as it takes, and what it serves fails until it stays up."
            )
        else:
            logger.warning(again)

    def start(
        self,
        name: str,
        cmd: list[str],
        daemon: bool = False,
        log_file: str = "",
        on_kill: Callable[[], None] | None = None,
        essential: bool = True,
    ) -> subprocess.Popen | None:
        """Start a process, track it, and send its output where log_mode says.

        In file mode a daemon writes to its log and any other child to stdout.
        stdout mode leaves every child on this process's stdout. Both mode reads
        each child through a pipe and writes to the two.

        Args:
            name: What the child is tracked and restarted as.
            cmd: Its argv.
            daemon: Whether file mode gives it a log.
            log_file: The log's name in log_dir, {name}.log when empty.
            on_kill: Clears what the child left when a signal killed it, or on
                any exit of an optional child.
            essential: False for a child the server runs without: it is restarted
                for as long as it takes, and health ignores it.

        """
        logger.info(f"Starting {name}...", command=" ".join(cmd))
        self._commands[name] = (cmd, daemon, log_file, on_kill)
        if not essential:
            self._optional.add(name)
        mode = getattr(self.config, "log_mode", "file")
        log_f = None
        if mode == "both" or (mode == "file" and daemon):
            log_f = self._open_log(name, log_file or f"{name}.log")
        stdout = stderr = None
        if mode == "both":
            # Read by _tee from the start: an unread pipe blocks the child.
            stdout, stderr = subprocess.PIPE, subprocess.STDOUT
        elif mode == "file" and daemon:
            stdout = stderr = subprocess.DEVNULL
            if log_f:
                stdout, stderr = log_f, subprocess.STDOUT
        try:
            proc = subprocess.Popen(cmd, stdout=stdout, stderr=stderr)
        except Exception as e:
            logger.error(f"Failed to start {name}: {e}")
            self.failed_starts[name] = str(e)
            return None
        if proc.stdout:
            tee = threading.Thread(target=_tee, args=(proc.stdout, log_f), daemon=True)
            tee.start()
            self._tees[name] = tee
        self.processes[name] = proc
        self.failed_starts.pop(name, None)
        logger.info(f"{name} started", pid=proc.pid)
        return proc

    def _open_log(self, name: str, log_file: str) -> BinaryIO | None:
        """Open a child's log for appending, or return None when that fails."""
        previous = self._daemon_logs.pop(name, None)
        if previous:
            self.flush_output()
            previous.close()
        log_dir = self.config.log_dir if self.config else Path("/var/log/vpn")
        try:
            log_f = (Path(log_dir) / log_file).open("ab")
            os.fchmod(log_f.fileno(), 0o640)
        except OSError:
            return None
        self._daemon_logs[name] = log_f
        return log_f

    def flush_output(self, timeout: float = 1.0) -> None:
        """Wait for what exited children wrote to reach stdout and the logs."""
        deadline = time.monotonic() + timeout
        for name, tee in self._tees.items():
            proc = self.processes.get(name)
            # A live child's pipe stays open, so only an exited one is joined.
            if proc and proc.poll() is not None:
                tee.join(max(0.0, deadline - time.monotonic()))

    def unhealthy(self) -> list[str]:
        """Names of essential children that failed to start or have since exited.

        Liveness and readiness read this, so one dead child fails the pod instead
        of hiding behind the processes that are still running.
        """
        # Copies: the probes call this while the supervisor starts a child.
        children = list(self.processes.items())
        exited = {n for n, p in children if p.poll() is not None}
        return sorted((exited | set(self.failed_starts)) - self._optional)

    def shutdown(self, exit_code: int = 0) -> None:
        """Gracefully shutdown all processes and exit with exit_code.

        Callers pass a non-zero code when the main VPN process died
        unexpectedly, so PID 1 reports failure and restart policies
        like on-failure actually fire.
        """
        # Clear readiness immediately so K8s stops routing traffic
        from lib.health import health

        health.set_ready(False)
        logger.info("Shutting down all VPN processes...")

        # Shut down WireGuard interface if active
        if self.config and self.config.protocol in (
            "wireguard",
            "both",
        ):
            logger.info("Shutting down WireGuard")
            subprocess.run(
                ["wg-quick", "down", str(self.config.wg_conf)],
                check=False,
            )
            from lib.network import remove_handshake_guard

            remove_handshake_guard(self.config)

        for name, proc in self.processes.items():
            if proc.poll() is None:
                self._send(name, proc, signal.SIGTERM)

        # One deadline for all of them: per-child timeouts add up past the
        # orchestrator's termination grace period.
        deadline = time.monotonic() + self.stop_timeout
        for name, proc in self.processes.items():
            try:
                proc.wait(timeout=max(0.0, deadline - time.monotonic()))
                logger.info(
                    f"{name} stopped",
                    pid=proc.pid,
                    returncode=proc.returncode,
                )
            except subprocess.TimeoutExpired:
                logger.warning(
                    f"{name} did not stop gracefully, sending SIGKILL",
                    pid=proc.pid,
                )
                # A child no signal can reach ends with the container.
                if self._send(name, proc, signal.SIGKILL):
                    proc.wait()

        self.flush_output()
        for log_f in self._daemon_logs.values():
            try:
                log_f.close()
            except OSError:
                pass
        logger.info("All processes stopped")
        sys.exit(exit_code)
