#  Project:      culvert
#  File:         kernel.py
#  Purpose:      Run shipped functions in a container and read the kernel back
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Run shipped functions in a culvert container and read what the kernel holds."""

import subprocess
import time
from collections.abc import Generator
from contextlib import contextmanager

NET = "culvert-test-e2e-kernel-net"
NOADMIN = "culvert-test-e2e-kernel-noadmin"

# What every script run in the container starts with.
PRELUDE = """
import json

from lib import network, wg_shared, wireguard
from lib.config import Config

cfg = Config.from_settings()
"""

RESET = """
for table in filter nat mangle; do
    iptables -t "$table" -F
    iptables -t "$table" -X
done
for link in wg0 wg9 onlink0; do
    ip link del "$link" 2>/dev/null
done
rm -rf /etc/vpn/pki/* /etc/vpn/clients/* /etc/vpn/server/wg0.conf /tmp/shared
true
"""


def _exec(
    container: str,
    command: list[str],
    *,
    env: dict[str, str] | None = None,
    stdin: str | None = None,
    check: bool = True,
    privileged: bool = False,
) -> subprocess.CompletedProcess:
    """`docker exec`, with the container's own output in any failure."""
    argv = ["docker", "exec", "-i"]
    if privileged:
        argv.append("--privileged")
    for name, value in (env or {}).items():
        argv += ["-e", f"{name}={value}"]
    done = subprocess.run(
        [*argv, container, *command],
        input=stdin or "",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )
    if check and done.returncode != 0:
        raise AssertionError(
            f"{container}: {command} exited {done.returncode}\n"
            f"stdout: {done.stdout}\nstderr: {done.stderr}"
        )
    return done


def shell(container: str, script: str, **kwargs) -> subprocess.CompletedProcess:
    """Run a bash script in the container."""
    return _exec(container, ["bash", "-c", script], **kwargs)


def python(
    script: str,
    env: dict[str, str] | None = None,
    *,
    container: str = NET,
    check: bool = True,
) -> subprocess.CompletedProcess:
    """Run a script against the image's own lib, configured by CULVERT_* env."""
    return _exec(
        container,
        ["python3", "-"],
        env=env,
        stdin=PRELUDE + script,
        check=check,
    )


def rules(table: str, chain: str, container: str = NET) -> list[str]:
    """The chain's rules as iptables-save holds them, in evaluation order."""
    # Reading needs NET_ADMIN, which the exec has even where the container has not.
    saved = _exec(container, ["iptables-save", "-t", table], privileged=True).stdout
    return [line for line in saved.splitlines() if line.startswith(f"-A {chain} ")]


def chains(table: str, container: str = NET) -> set[str]:
    """The chain names the table holds."""
    saved = _exec(container, ["iptables-save", "-t", table], privileged=True).stdout
    return {line.split()[0][1:] for line in saved.splitlines() if line.startswith(":")}


def _mark(log: str, address: str) -> None:
    """Change a sentinel rule until the monitor's log shows it."""
    deadline = time.monotonic() + 10
    while True:
        shell(NET, f"iptables -A SENTINEL -s {address} -j RETURN")
        if address in shell(NET, f"cat {log}").stdout:
            return
        assert time.monotonic() < deadline, f"the monitor never reported {address}"
        time.sleep(0.2)


@contextmanager
def watching() -> Generator[list[str]]:
    """Collect the rule changes the kernel reports while the block runs, in order."""
    changes: list[str] = []
    log = shell(NET, "mktemp").stdout.strip()
    shell(
        NET,
        "iptables -N SENTINEL && setsid -f timeout 60"
        f" stdbuf -oL xtables-monitor --event > {log} 2>&1",
    )
    _mark(log, "192.0.2.1")
    yield changes
    _mark(log, "192.0.2.2")
    for line in shell(NET, f"cat {log}").stdout.splitlines():
        _, found, change = line.partition("EVENT: iptables ")
        if found:
            changes.append(change.strip())


def reset() -> None:
    """Empty the tables, drop the test interfaces and clear the PKI."""
    shell(NET, RESET)
