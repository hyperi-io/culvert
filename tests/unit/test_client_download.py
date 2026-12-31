#  Project:      culvert
#  File:         test_client_download.py
#  Purpose:      Test client download HTTP server
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Unit tests for ClientDownloadHandler and BaseHandler.

Tests the HTTP server functionality for serving VPN client configs.
Uses real HTTP requests against a test server - no mocking of internals.
"""

import http.client
import socket
import ssl
import subprocess
import threading
import time
from http.server import HTTPServer

import pytest
from lib.download import (
    ClientDownloadHandler,
    ClientDownloadServer,
    start_client_download_server,
)
from lib.health import BaseHandler


@pytest.fixture
def restore_handler_config(monkeypatch):
    """Put back the handler's class-level config, which the real server sets."""
    for attr in ("auth_token", "clients_dir"):
        monkeypatch.setattr(
            ClientDownloadHandler, attr, getattr(ClientDownloadHandler, attr)
        )


class TestBaseHandler:
    """Tests for BaseHandler shared utilities."""

    @pytest.fixture
    def handler_class(self):
        """Create a test handler class that exercises BaseHandler methods."""

        class TestHandler(BaseHandler):
            def do_GET(self):  # noqa: N802
                if self.path == "/json":
                    self.send_json({"status": "ok", "count": 42})
                elif self.path == "/json-error":
                    self.send_json({"error": "not found"}, status=404)
                elif self.path == "/html":
                    self.send_html("<h1>Test</h1>")
                elif self.path == "/html-error":
                    self.send_html("<h1>Error</h1>", status=500)
                else:
                    self.send_error(404)

        return TestHandler

    @pytest.fixture
    def test_server(self, handler_class):
        """Start a test HTTP server."""
        server = HTTPServer(("127.0.0.1", 0), handler_class)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
        yield port
        server.shutdown()

    def test_send_json_success(self, test_server):
        """send_json() returns JSON with correct content-type."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/json")
        response = conn.getresponse()

        assert response.status == 200
        assert response.getheader("Content-Type") == "application/json"
        body = response.read().decode()
        assert '"status": "ok"' in body
        assert '"count": 42' in body
        conn.close()

    def test_send_json_with_status(self, test_server):
        """send_json() respects custom status code."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/json-error")
        response = conn.getresponse()

        assert response.status == 404
        assert response.getheader("Content-Type") == "application/json"
        conn.close()

    def test_send_html(self, test_server):
        """send_html() returns HTML with correct content-type."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/html")
        response = conn.getresponse()

        assert response.status == 200
        assert "text/html" in (response.getheader("Content-Type") or "")
        assert response.read().decode() == "<h1>Test</h1>"
        conn.close()

    def test_send_html_with_status(self, test_server):
        """send_html() respects custom status code."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/html-error")
        response = conn.getresponse()

        assert response.status == 500
        conn.close()


class TestClientDownloadHandler:
    """Tests for ClientDownloadHandler VPN config server."""

    @pytest.fixture
    def clients_dir(self, temp_dir):
        """Create a mock clients directory with test .ovpn files."""
        clients = temp_dir / "clients"
        clients.mkdir()

        # Create test .ovpn files
        (clients / "user1-udp.ovpn").write_text(
            "client\nremote vpn.example.com 1194 udp\n"
        )
        (clients / "user1-tcp.ovpn").write_text(
            "client\nremote vpn.example.com 443 tcp\n"
        )
        (clients / "user2-udp.ovpn").write_text(
            "client\nremote vpn.example.com 1194 udp\n"
        )
        (clients / "user1").mkdir()
        (clients / "user1" / "wg-split.conf").write_text(
            "[Interface]\nAddress = 10.9.0.2\n"
        )
        # Not a client name, so nothing under it is served.
        (clients / "not.a.client").mkdir()
        (clients / "not.a.client" / "wg-split.conf").write_text("[Interface]\n")
        (clients / "user1.zip").write_bytes(b"PK\x03\x04zip")
        (clients / "vpn-client-setup.md").write_text("# not a client config\n")
        (clients / 'x"><b>.conf').write_text("[Interface]\n")

        return clients

    @pytest.fixture
    def test_server(self, clients_dir):
        """Start ClientDownloadHandler test server."""
        # Set class-level config
        ClientDownloadHandler.clients_dir = clients_dir

        server = HTTPServer(("127.0.0.1", 0), ClientDownloadHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
        yield port
        server.shutdown()

    def test_list_clients_root(self, test_server):
        """GET / returns HTML file listing."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/")
        response = conn.getresponse()

        assert response.status == 200
        assert "text/html" in (response.getheader("Content-Type") or "")

        body = response.read().decode()
        assert "VPN Client Configurations" in body
        assert "user1-udp.ovpn" in body
        assert "user1-tcp.ovpn" in body
        assert "user2-udp.ovpn" in body
        conn.close()

    def test_download_client_file(self, test_server):
        """GET /clients/user1-udp.ovpn downloads the file."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/clients/user1-udp.ovpn")
        response = conn.getresponse()

        assert response.status == 200
        assert response.getheader("Content-Type") == "application/octet-stream"
        assert "attachment" in (response.getheader("Content-Disposition") or "")
        assert "user1-udp.ovpn" in (response.getheader("Content-Disposition") or "")

        body = response.read().decode()
        assert "client" in body
        assert "remote vpn.example.com 1194 udp" in body
        conn.close()

    def test_listing_includes_wireguard_configs_and_the_zip_but_not_other_files(
        self, test_server
    ):
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/")
        body = conn.getresponse().read().decode()
        conn.close()

        assert "user1/wg-split.conf" in body
        assert "user1.zip" in body
        assert "vpn-client-setup.md" not in body
        assert "not.a.client" not in body

    def test_listing_escapes_file_names(self, test_server):
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/")
        body = conn.getresponse().read().decode()
        conn.close()

        assert "<b>" not in body
        assert "x&quot;&gt;&lt;b&gt;.conf" in body

    @pytest.mark.parametrize(
        ("name", "status", "content"),
        [
            ("user1/wg-split.conf", 200, b"[Interface]\nAddress = 10.9.0.2\n"),
            ("user1.zip", 200, b"PK\x03\x04zip"),
            ("vpn-client-setup.md", 404, None),
            ("missing/wg-full.conf", 404, None),
            ("not.a.client/wg-split.conf", 400, None),
            ("user1/extra/wg-split.conf", 400, None),
            ("user1//wg-split.conf", 400, None),
        ],
    )
    def test_download_wireguard_conf_and_zip(self, test_server, name, status, content):
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", f"/clients/{name}")
        response = conn.getresponse()
        body = response.read()
        conn.close()

        assert response.status == status
        if content is not None:
            assert body == content
            disposition = response.getheader("Content-Disposition") or ""
            assert name.rsplit("/", 1)[-1] in disposition

    @pytest.mark.parametrize("path", ["/clients/nonexistent.ovpn", "/unknown"])
    def test_missing_target_is_404(self, test_server, path):
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", path)
        response = conn.getresponse()

        assert response.status == 404
        conn.close()

    def test_health_endpoint(self, test_server):
        """GET /health returns JSON status."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/health")
        response = conn.getresponse()

        assert response.status == 200
        assert response.getheader("Content-Type") == "application/json"
        body = response.read().decode()
        assert '"status": "ok"' in body
        conn.close()

    def test_path_traversal_dotdot(self, test_server):
        """Path traversal with .. is rejected."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/clients/../../../etc/passwd")
        response = conn.getresponse()

        # Should be 400 (invalid filename) or 404
        assert response.status in (400, 404)
        conn.close()

    def test_path_traversal_encoded(self, test_server):
        """Path traversal attempts in filename are rejected."""
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", "/clients/..%2F..%2Fetc%2Fpasswd.ovpn")
        response = conn.getresponse()

        # The handler checks for ".." in filename, should reject or 404
        assert response.status in (400, 404)
        conn.close()


class TestClientDownloadAuth:
    """Bearer-token auth: required when configured, /health exempt, fail-closed."""

    TOKEN = "test-token-xyz"

    @pytest.fixture
    def clients_dir(self, temp_dir):
        clients = temp_dir / "clients"
        clients.mkdir()
        (clients / "alice-udp-split.ovpn").write_text("client\n")
        return clients

    @pytest.fixture
    def test_server(self, clients_dir):
        ClientDownloadHandler.clients_dir = clients_dir
        ClientDownloadHandler.auth_token = self.TOKEN
        server = HTTPServer(("127.0.0.1", 0), ClientDownloadHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever)
        thread.daemon = True
        thread.start()
        yield port
        server.shutdown()
        # Reset class attr so other test classes run in no-auth mode.
        ClientDownloadHandler.auth_token = ""

    @pytest.mark.parametrize(
        ("path", "authorization", "status"),
        [
            pytest.param("/", None, 401, id="listing-without-token"),
            pytest.param(
                "/clients/alice-udp-split.ovpn",
                None,
                401,
                id="download-without-token",
            ),
            pytest.param(
                "/clients/alice-udp-split.ovpn",
                f"Bearer {TOKEN}",
                200,
                id="download-with-token",
            ),
            pytest.param("/", "Bearer nope", 401, id="wrong-token"),
            # Liveness probes carry no token.
            pytest.param("/health", None, 200, id="health-without-token"),
        ],
    )
    def test_bearer_token(self, test_server, path, authorization, status):
        headers = {"Authorization": authorization} if authorization else {}
        conn = http.client.HTTPConnection("127.0.0.1", test_server)
        conn.request("GET", path, headers=headers)
        assert conn.getresponse().status == status
        conn.close()


class TestStartServerFailClosed:
    """The server refuses to start without an auth token."""

    def test_start_refuses_without_token(self, temp_dir):
        from lib.download import start_client_download_server

        with pytest.raises(ValueError, match="(?i)token"):
            start_client_download_server(0, temp_dir, auth_token="")

    @pytest.mark.parametrize(
        ("tls_cert", "tls_key"), [("cert.pem", ""), ("", "key.pem")]
    )
    def test_start_refuses_half_a_tls_pair(
        self, temp_dir, restore_handler_config, tls_cert, tls_key
    ):
        """A lone cert or key must not fall back to serving the token over HTTP."""
        with pytest.raises(ValueError, match="(?i)together"):
            start_client_download_server(
                0, temp_dir, auth_token="token", tls_cert=tls_cert, tls_key=tls_key
            )

    def test_port_in_use_stops_startup(self, temp_dir, restore_handler_config):
        """A taken port must fail loudly rather than leave downloads unserved."""
        with socket.socket() as holder:
            holder.bind(("127.0.0.1", 0))
            holder.listen()
            port = holder.getsockname()[1]
            with pytest.raises(OSError):
                start_client_download_server(port, temp_dir, auth_token="token")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class TestStartedServerEdges:
    """The server as start_client_download_server builds it, under hostile peers."""

    TOKEN = "pässwort"

    @pytest.fixture
    def port(self, temp_dir, restore_handler_config):
        (temp_dir / "alice-udp-split.ovpn").write_text("client\n")
        port = _free_port()
        server = start_client_download_server(port, temp_dir, auth_token=self.TOKEN)
        yield port
        server.shutdown()
        server.server_close()

    @staticmethod
    def _get(port: int, path: str, authorization: str | None = None) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        headers = {"Authorization": authorization} if authorization else {}
        try:
            conn.request("GET", path, headers=headers)
            return conn.getresponse().status
        finally:
            conn.close()

    def test_a_silent_peer_does_not_block_other_downloads(self, port):
        with socket.create_connection(("127.0.0.1", port), timeout=5):
            assert self._get(port, "/health") == 200

    def test_connections_past_the_cap_are_closed_not_queued(
        self, temp_dir, monkeypatch
    ):
        monkeypatch.setattr(ClientDownloadServer, "max_connections", 2)
        monkeypatch.setattr(ClientDownloadHandler, "auth_token", "")
        port = _free_port()
        server = start_client_download_server(port, temp_dir, auth_token="tok")
        try:
            held = [socket.create_connection(("127.0.0.1", port)) for _ in range(2)]
            # Until the server has accepted both held connections an extra one is
            # still served, so it idles and the read times out. Once the cap is
            # reached it is closed at once, which reads as empty.
            deadline = time.monotonic() + 10
            closed = False
            while not closed and time.monotonic() < deadline:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as extra:
                    try:
                        closed = extra.recv(1) == b""
                    except TimeoutError:
                        pass
            assert closed
            for conn in held:
                conn.close()
        finally:
            server.shutdown()
            server.server_close()

    @pytest.mark.parametrize(
        ("authorization", "status"),
        [
            # A client sends its token as UTF-8 bytes, which http.server reads as latin-1.
            (f"Bearer {TOKEN}".encode().decode("latin-1"), 200),
            # Not the token's bytes, and not ASCII: must be refused, not raise.
            ("Bearer café", 401),
        ],
    )
    def test_non_ascii_bearer_is_compared_as_bytes(self, port, authorization, status):
        assert self._get(port, "/", authorization) == status


class TestListingPage:
    """The listing page for each state of the clients directory."""

    @pytest.mark.parametrize(
        ("files", "path", "status", "expected"),
        [
            pytest.param(
                ("user1-udp.ovpn",), "/clients/", 200, "user1-udp.ovpn", id="listed"
            ),
            pytest.param((), "/", 200, "No client configs available", id="empty-dir"),
            pytest.param(None, "/", 503, "Clients directory not found", id="no-dir"),
        ],
    )
    def test_listing_page(self, temp_dir, files, path, status, expected):
        clients = temp_dir / "clients"
        if files is not None:
            clients.mkdir()
            for name in files:
                (clients / name).write_text("client\n")
        ClientDownloadHandler.clients_dir = clients
        server = HTTPServer(("127.0.0.1", 0), ClientDownloadHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1])
            conn.request("GET", path)
            response = conn.getresponse()

            assert response.status == status
            assert expected in response.read().decode()
            conn.close()
        finally:
            server.shutdown()
            server.server_close()


class TestDownloadServerTlsFloor:
    """The TLS listener must refuse anything below 1.3.

    Exercised through a real handshake rather than by reading the context back:
    what matters is what a client can actually negotiate. The negative case is
    the point - a 1.2-capped client has to be REFUSED, because without a stated
    floor PROTOCOL_TLS_SERVER inherits the platform OpenSSL's default and will
    serve .ovpn files, client private key included, over it.
    """

    KEY_TYPES = {
        "rsa-2048": ["rsa:2048"],
        "p-256": ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
        "p-384": ["ec", "-pkeyopt", "ec_paramgen_curve:P-384"],
    }

    @classmethod
    def _issue(cls, directory, key_type: str) -> None:
        """Write a self-signed pair of this key type over the server's files."""
        cert, key = directory / "server.pem", directory / "server.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-sha384" if key_type == "p-384" else "-sha256",
                "-newkey",
                *cls.KEY_TYPES[key_type],
                "-nodes",
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
            ],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    @pytest.fixture
    def tls_server(self, request, temp_dir, restore_handler_config):
        """Run the real download server on a self-signed cert for one test."""
        self._issue(temp_dir, getattr(request, "param", "rsa-2048"))

        # Claim an ephemeral port and hand the number over: the server takes a
        # fixed port and returns nothing, so there is no way to learn one it
        # chose itself.
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        clients = temp_dir / "tls-clients"
        clients.mkdir()
        server = start_client_download_server(
            port=port,
            clients_dir=clients,
            auth_token="test-token",
            tls_cert=str(temp_dir / "server.pem"),
            tls_key=str(temp_dir / "server.key"),
        )
        yield port
        server.shutdown()
        server.server_close()

    @staticmethod
    def _client_context(max_version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
        """A client context that trusts the self-signed test certificate."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        if max_version is not None:
            ctx.maximum_version = max_version
        return ctx

    @classmethod
    def _handshake(cls, port: int, max_version: ssl.TLSVersion | None) -> str | None:
        """Negotiated TLS version, or None if the server refused."""
        ctx = cls._client_context(max_version)
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                    return tls.version()
        except ssl.SSLError:
            return None

    def test_tls12_client_is_refused(self, tls_server):
        """A client that cannot do 1.3 gets no connection at all."""
        assert self._handshake(tls_server, ssl.TLSVersion.TLSv1_2) is None, (
            "the server accepted TLS 1.2, so the download endpoint would hand"
            " client private keys over a connection weaker than the one the"
            " README promises"
        )

    @pytest.mark.parametrize("tls_server", KEY_TYPES, indirect=True)
    def test_tls13_client_connects(self, tls_server):
        """The floor is a floor, not a wall - 1.3 works on each key an operator may hold."""
        assert self._handshake(tls_server, None) == "TLSv1.3"

    def test_a_renewed_certificate_is_served_with_no_restart(
        self, tls_server, temp_dir, monkeypatch
    ):
        """A connection after the renewal gets the new certificate."""

        def served() -> str:
            return ssl.get_server_certificate(("127.0.0.1", tls_server), timeout=10)

        def on_disk() -> str:
            pem = (temp_dir / "server.pem").read_text(encoding="utf-8")
            return ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(pem))

        first = on_disk()
        assert served() == first

        self._issue(temp_dir, "p-256")
        assert on_disk() != first
        # Past scalo's 30 seconds between looks at the files.
        real = time.monotonic
        monkeypatch.setattr(time, "monotonic", lambda: real() + 60)
        renewed = on_disk()
        assert served() == renewed

        key = (temp_dir / "server.key").read_bytes()
        self._issue(temp_dir, "p-256")
        for ahead, broken in ((120, key), (180, b"-----BEGIN"), (240, b"")):
            (temp_dir / "server.key").write_bytes(broken)
            monkeypatch.setattr(time, "monotonic", lambda ahead=ahead: real() + ahead)
            assert served() == renewed, "a pair that does not load is never served"

    def test_a_client_that_hangs_up_after_the_handshake_is_routine(
        self, tls_server, capfd
    ):
        """A TLS probe that never sends a request must not print a server traceback."""
        assert self._handshake(tls_server, None) == "TLSv1.3"
        assert self._handshake(tls_server, ssl.TLSVersion.TLSv1_2) is None
        self._wait_for_handlers()

        err = capfd.readouterr().err
        assert "Traceback" not in err, err

    @staticmethod
    def _wait_for_handlers() -> None:
        """Block until every connection thread has finished, so its output is in."""
        deadline = time.monotonic() + 10
        while any("process_request_thread" in t.name for t in threading.enumerate()):
            assert time.monotonic() < deadline, "a connection thread is still running"
            time.sleep(0.05)

    def test_a_silent_tls_peer_does_not_block_other_clients(self, tls_server):
        """The handshake must not run in the accept loop, where one peer stalls all."""
        with socket.create_connection(("127.0.0.1", tls_server), timeout=5):
            assert self._handshake(tls_server, None) == "TLSv1.3"
