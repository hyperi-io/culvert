#  Project:      culvert
#  File:         helpers.py
#  Purpose:      Helper functions for E2E VPN connection tests
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Helper functions for E2E VPN connection tests."""

import re
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

COMPOSE_DIR = Path(__file__).parent
TARGET_IP = "172.30.0.20"
TARGET_URL = f"http://{TARGET_IP}/"
TARGET_RESPONSE = "culvert-test-e2e-target-ok"

# Container names for the connectivity stack, matching docker-compose.yml.
# Defined once: these were repeated as literals across the suite and a rename
# left one copy pointing at a container that no longer existed.
SERVER_CONTAINER = "culvert-test-e2e-server"
CLIENT_CONTAINER = "culvert-test-e2e-client"
TARGET_CONTAINER = "culvert-test-e2e-target"

# A second, independent client. Concurrency is the only thing it exists for:
# one container cannot hold two tunnels on the same interface name, so proving
# that a shared credential carries two live connections needs two hosts.
CLIENT_B_CONTAINER = "culvert-test-e2e-client-b"

# The server as the client sees it, on the shared external network.
SERVER_IP = "172.30.1.10"

# The server's address on the internal network, which the client reaches only
# through a gateway.
SERVER_INTERNAL_IP = "172.30.0.10"

# The plain VPN listeners, as (protocol, port). Blocking exactly these leaves
# only the web ports (443 stunnel, 4443 wstunnel) reachable, which is the
# network condition the HTTPS-tunnelled listeners exist for.
PLAIN_VPN_PORTS = (("udp", 1194), ("tcp", 1194), ("udp", 51820))


def docker_exec(
    container: str,
    cmd: str | list[str],
    timeout: int = 30,
    check: bool = True,
    *,
    env: dict[str, str] | None = None,
    stdin: str | None = None,
    privileged: bool = False,
) -> subprocess.CompletedProcess:
    """Run a command inside a container via docker exec, a string under bash.

    On failure the container's own stderr is put in the exception message.
    CalledProcessError carries it on an attribute that pytest does not print, so
    without this a failing exec reports only the exit status and the command -
    which says nothing about why it failed.
    """
    argv = ["docker", "exec"]
    if stdin is not None:
        argv.append("-i")
    if privileged:
        argv.append("--privileged")
    for name, value in (env or {}).items():
        argv += ["-e", f"{name}={value}"]
    command = ["bash", "-c", cmd] if isinstance(cmd, str) else cmd
    result = subprocess.run(
        [*argv, container, *command],
        input=stdin,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"docker exec {container} failed (exit {result.returncode})\n"
            f"  command: {cmd}\n"
            f"  stdout: {result.stdout.strip()}\n"
            f"  stderr: {result.stderr.strip()}"
        )
    return result


def container_logs(container: str, tail: int | None = None) -> str:
    """What the container wrote to stdout and stderr, or its last lines."""
    last = [] if tail is None else ["--tail", str(tail)]
    done = subprocess.run(
        ["docker", "logs", *last, container],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=30,
    )
    return done.stdout + done.stderr


def until[T](
    found: Callable[[], T | None],
    what: str,
    seconds: int = 60,
    context: Callable[[], str] | None = None,
) -> T:
    """Poll each second until found() is truthy, and return what it gave."""
    deadline = time.monotonic() + seconds
    while not (result := found()):
        assert time.monotonic() < deadline, (
            f"never happened: {what}\n{context() if context else ''}"
        )
        time.sleep(1)
    return result


def curl_target(timeout: int = 5, container: str = CLIENT_CONTAINER) -> str | None:
    """Curl the target from a client container. Returns body or None."""
    result = docker_exec(
        container,
        f"curl -sf --connect-timeout {timeout} {TARGET_URL}",
        timeout=timeout + 5,
        check=False,
    )
    if result.returncode == 0:
        return result.stdout.strip()
    return None


def assert_tunnel_mode(
    interface: str, mode: str, container: str = CLIENT_CONTAINER
) -> None:
    """Check the tunnel routes the way the requested mode says it should.

    Without this the two modes are indistinguishable from a connectivity test: a
    split config that accidentally pulled a default route down would still reach
    the target and still pass, and so would a full config that only routed the
    pushed prefix.

    Args:
        interface: tun0 or wg0.
        mode: "split" or "full".
    """
    to_target = docker_exec(container, f"ip route get {TARGET_IP}", check=False).stdout
    assert f"dev {interface}" in to_target, (
        f"{mode} tunnel does not route the target through {interface}:\n{to_target}"
    )

    # 1.1.1.1 stands in for "anywhere else". Nothing is sent to it.
    elsewhere = docker_exec(container, "ip route get 1.1.1.1", check=False).stdout
    if mode == "full":
        assert f"dev {interface}" in elsewhere, (
            "full tunnel is not carrying the default route - traffic outside the"
            f" pushed prefixes still leaves directly:\n{elsewhere}"
        )
    else:
        assert f"dev {interface}" not in elsewhere, (
            "split tunnel has captured the default route, so it is behaving as a"
            f" full tunnel and this test is not covering split at all:\n{elsewhere}"
        )


def wait_for_tunnel(
    interface: str = "tun0", timeout: int = 30, container: str = CLIENT_CONTAINER
) -> str:
    """Poll until tunnel interface has an IP. Returns the IP address."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = docker_exec(
            container,
            f"ip -4 addr show dev {interface} 2>/dev/null | grep -oP 'inet \\K[0-9.]+'",
            check=False,
        )
        ip = result.stdout.strip()
        if ip:
            return ip
        time.sleep(1)
    raise TimeoutError(
        f"Tunnel interface {interface} did not get an IP in {container}"
        f" within {timeout}s"
    )


def connect_openvpn(
    config_name: str, container: str = CLIENT_CONTAINER, options: str = ""
) -> None:
    """Start OpenVPN in background inside a client container, with extra options."""
    config_path = f"/etc/vpn/clients/{config_name}"
    docker_exec(
        container,
        f"openvpn --config {config_path}"
        " --daemon --log /tmp/openvpn.log"
        f" --connect-retry 1 --connect-retry-max 3 {options}",
    )


def disconnect_openvpn(container: str = CLIENT_CONTAINER) -> None:
    """Kill all OpenVPN processes in a client container."""
    docker_exec(
        container,
        "pkill -SIGTERM openvpn || true",
        check=False,
    )
    time.sleep(2)


def connect_openvpn_https(ovpn_name: str, stunnel_name: str, options: str = "") -> None:
    """Start client-side stunnel + OpenVPN for HTTPS mode, with extra options."""
    stunnel_path = f"/etc/vpn/clients/{stunnel_name}"

    # Patch stunnel config for e2e: disable cert verification (self-signed),
    # remove verifyChain/checkHost, and switch to background mode
    docker_exec(
        CLIENT_CONTAINER,
        f"sed"
        f" -e 's/^foreground.*/foreground = no/'"
        f" -e '/^verifyChain/d'"
        f" -e '/^checkHost/d'"
        f" -e '/^CApath/d'"
        f" {stunnel_path} > /tmp/stunnel-client.conf"
        " && echo 'verify = 0' >> /tmp/stunnel-client.conf",
    )

    # Start client-side stunnel (runs in background with foreground = no)
    docker_exec(CLIENT_CONTAINER, "stunnel /tmp/stunnel-client.conf")
    time.sleep(1)

    # Start OpenVPN connecting to local stunnel port
    ovpn_path = f"/etc/vpn/clients/{ovpn_name}"
    docker_exec(
        CLIENT_CONTAINER,
        f"openvpn --config {ovpn_path}"
        " --daemon --log /tmp/openvpn.log"
        f" --connect-retry 1 --connect-retry-max 3 {options}",
    )


def disconnect_openvpn_https() -> None:
    """Kill OpenVPN and stunnel in the client container."""
    docker_exec(
        CLIENT_CONTAINER,
        "pkill -SIGTERM openvpn || true; pkill -SIGTERM stunnel || true",
        check=False,
    )
    time.sleep(2)


def connect_wireguard(config_name: str, container: str = CLIENT_CONTAINER) -> None:
    """Start WireGuard via wg-quick inside a client container.

    wg-quick requires the config to be at /etc/wireguard/<iface>.conf
    or specified as just an interface name. We copy to /etc/wireguard/wg0.conf.
    """
    src = f"/etc/vpn/clients/{config_name}"
    # Copy config and strip DNS line (resolvconf not available in container)
    docker_exec(
        container,
        f"mkdir -p /etc/wireguard && sed '/^DNS/d' {src} > /etc/wireguard/wg0.conf",
    )
    docker_exec(
        container,
        "wg-quick up wg0",
    )


def disconnect_wireguard(
    config_name: str,  # noqa: ARG001
    container: str = CLIENT_CONTAINER,
) -> None:
    """Stop WireGuard via wg-quick inside a client container."""
    docker_exec(
        container,
        "wg-quick down wg0",
        check=False,
    )


def connect_wireguard_https_tunnel(
    config_name: str, server: str = "", ca: str = "", prefix: str = ""
) -> None:
    """Start wstunnel client + WireGuard for WireGuard-over-HTTPS mode.

    The HTTPS-tunnel client config points Endpoint at 127.0.0.1:51820 (local wstunnel).
    wstunnel client tunnels that UDP over WebSocket/TLS to the server. A given
    server address replaces the endpoint the config dials, and a given prefix the
    path prefix. With ca, a file in the client, the server's certificate is checked
    against it.
    """
    src = f"/etc/vpn/clients/{config_name}"
    # Copy config, strip DNS line
    docker_exec(
        CLIENT_CONTAINER,
        f"mkdir -p /etc/wireguard && sed '/^DNS/d' {src} > /etc/wireguard/wg0.conf",
    )

    # Run the wstunnel command the config itself documents. Without a CA to trust
    # the certificate check is dropped. setsid daemonises it inside docker exec.
    documented = docker_exec(
        CLIENT_CONTAINER, f"sed -n 's/^#   \\(wstunnel client .*\\)$/\\1/p' {src}"
    ).stdout.strip()
    assert documented, f"{config_name} documents no wstunnel command"
    command = documented
    if ca:
        assert " --tls-verify-certificate" in command, command
        assert " --http-upgrade-path-prefix " in command, command
        command = f"env SSL_CERT_FILE={ca} {command}"
    else:
        command = command.replace(" --tls-verify-certificate", "")
    if server:
        command = re.sub(r"wss://[^:]+:", f"wss://{server}:", command)
    if prefix:
        command = re.sub(r"(--http-upgrade-path-prefix) \S+", rf"\1 {prefix}", command)
    docker_exec(
        CLIENT_CONTAINER,
        f"setsid {command} </dev/null >/tmp/wstunnel.log 2>&1 &",
    )
    time.sleep(2)

    # Start WireGuard (connects to local wstunnel listener)
    docker_exec(
        CLIENT_CONTAINER,
        "wg-quick up wg0",
    )


def disconnect_wireguard_https_tunnel(config_name: str) -> None:  # noqa: ARG001
    """Stop WireGuard and wstunnel client."""
    docker_exec(
        CLIENT_CONTAINER,
        "wg-quick down wg0 2>/dev/null; pkill -SIGTERM wstunnel || true",
        check=False,
    )
    time.sleep(1)


def has_wireguard_module(container: str = CLIENT_CONTAINER) -> bool:
    """Check if WireGuard kernel module is available."""
    if Path("/sys/module/wireguard").exists():
        return True
    # Try creating a wireguard interface in a running NET_ADMIN container
    result = docker_exec(
        container,
        "ip link add wg-test type wireguard 2>/dev/null"
        " && ip link del wg-test 2>/dev/null"
        " && echo ok",
        check=False,
    )
    return "ok" in result.stdout


def block_plain_vpn_ports() -> None:
    """Block the client's egress to every plain VPN listener on the server.

    Leaves TCP 443 and 4443 open, so the only way out is a tunnel wrapped in
    TLS on a web port. REJECT rather than DROP so a blocked attempt fails fast
    instead of burning the test's timeout.
    """
    for proto, port in PLAIN_VPN_PORTS:
        docker_exec(
            CLIENT_CONTAINER,
            f"iptables -I OUTPUT -d {SERVER_IP} -p {proto} --dport {port} -j REJECT",
        )


def unblock_plain_vpn_ports() -> None:
    """Remove the egress blocks added by block_plain_vpn_ports."""
    for proto, port in PLAIN_VPN_PORTS:
        docker_exec(
            CLIENT_CONTAINER,
            f"iptables -D OUTPUT -d {SERVER_IP} -p {proto} --dport {port} -j REJECT",
            check=False,
        )


def tcp_port_reachable(port: int, host: str = SERVER_IP, timeout: int = 5) -> bool:
    """Whether a TCP connect to host:port succeeds from the client."""
    result = docker_exec(
        CLIENT_CONTAINER,
        f"timeout {timeout} bash -c '</dev/tcp/{host}/{port}'",
        timeout=timeout + 5,
        check=False,
    )
    return result.returncode == 0


def tls_handshake(port: int, host: str = SERVER_IP, timeout: int = 10) -> str:
    """Complete a TLS handshake against host:port and return openssl's report.

    Proves the listener really is speaking TLS, not just accepting bytes on a
    web port. Returns stdout+stderr so the caller can assert on the negotiated
    protocol. An empty string means the handshake did not complete.
    """
    result = docker_exec(
        CLIENT_CONTAINER,
        f"timeout {timeout} openssl s_client -connect {host}:{port}"
        " -servername vpn-server -brief </dev/null 2>&1",
        timeout=timeout + 5,
        check=False,
    )
    return result.stdout + result.stderr


def get_openvpn_log(container: str = CLIENT_CONTAINER) -> str:
    """Get the OpenVPN log from a client container (for debugging)."""
    result = docker_exec(
        container,
        "cat /tmp/openvpn.log 2>/dev/null",
        check=False,
    )
    return result.stdout
