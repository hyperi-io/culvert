#  Project:      culvert
#  File:         download.py
#  Purpose:      Client config download HTTPS server
#  Language:     Python
#
#  License:      Apache-2.0
#  Copyright:    (c) 2026 HYPERI PTY LIMITED

"""Client config download server for culvert.

Provides a simple web interface for the operator to download the
VPN client configs: OpenVPN .ovpn, WireGuard and stunnel .conf, and the
per-client .zip that bundles them.
"""

import hmac
import html
import ssl
import threading
from datetime import datetime
from http.server import ThreadingHTTPServer
from pathlib import Path

from scalo.crypto import TlsException, server_ssl_context
from scalo.logger import logger

from lib.health import BaseHandler
from lib.pki import validate_client_name

# What generate-client writes for a client: OpenVPN (.ovpn), WireGuard and
# stunnel (.conf) and the per-client bundle (.zip).
SERVED_SUFFIXES = (".ovpn", ".conf", ".zip")

# An operator's certificate is often RSA or P-256, which cnsa2 alone can't sign with.
DOWNLOAD_TLS_EXCEPTION = TlsException(
    "client-download-public-pki",
    "an operator's certificate may be RSA or P-256",
    signatures="public_pki",
)


class ClientDownloadHandler(BaseHandler):
    """HTTP handler for downloading client config files.

    These configs embed client private keys, so every route except /health
    requires a bearer token. This server speaks plain HTTP unless started with
    a TLS cert/key. Otherwise bind it to loopback and front it with a proxy
    that terminates TLS.
    """

    clients_dir: Path = Path("/etc/vpn/clients")
    # Empty token = no-auth mode. The only production entry point
    # (start_client_download_server) refuses to start without a token, so an
    # empty token here is reachable only in tests or direct construction.
    auth_token: str = ""

    # Idle seconds before a connection is dropped, TLS handshake included.
    timeout = 10  # noqa: V107 - StreamRequestHandler reads it

    def _authorised(self) -> bool:
        """Return True when no token is configured, or a matching Bearer is presented."""
        if not self.auth_token:
            return True
        # compare_digest raises TypeError on a non-ASCII str, so compare bytes.
        # The header is decoded as latin-1, which encodes back to the wire bytes.
        presented = self.headers.get("Authorization", "").encode("latin-1")
        return hmac.compare_digest(presented, f"Bearer {self.auth_token}".encode())

    def handle(self) -> None:  # noqa: V105 - socketserver calls it once per connection
        """Serve one connection, treating a client that hangs up or fails TLS as routine."""
        try:
            super().handle()
        except BrokenPipeError, ConnectionResetError, ssl.SSLError:
            # A client gone before its TLS 1.3 session tickets are written, or
            # one that cannot negotiate TLS 1.3, lands here.
            logger.debug(
                "Client disconnected mid-exchange", client_ip=self.client_address[0]
            )

    def do_GET(self) -> None:  # noqa: N802, V105 - BaseHTTPRequestHandler dispatches GET by name
        """Handle GET requests."""
        # Health stays unauthenticated for liveness probes.
        if self.path == "/health":
            self.send_json({"status": "ok"})
            return

        if not self._authorised():
            self.send_error(401, "Unauthorized")
            return

        if self.path in ("/", "/clients", "/clients/"):
            self._list_clients()
        elif self.path.startswith("/clients/") and self.path.endswith(SERVED_SUFFIXES):
            self._download_client()
        else:
            self.send_error(404, "Not Found")

    def _list_clients(self) -> None:
        """List available client configs."""
        if not self.clients_dir.exists():
            self.send_html(
                self._render_error("Clients directory not found"),
                503,
            )
            return

        config_files = [
            f
            for f in self.clients_dir.iterdir()
            if f.is_file() and f.suffix in SERVED_SUFFIXES
        ]
        # WireGuard configs sit in a directory per client.
        for client_dir in self.clients_dir.iterdir():
            if client_dir.is_dir() and validate_client_name(client_dir.name):
                config_files.extend(
                    f
                    for f in client_dir.iterdir()
                    if f.is_file() and f.suffix == ".conf"
                )
        config_files.sort()

        if not config_files:
            self.send_html(self._render_error("No client configs available"))
            return

        self.send_html(self._render_file_list(config_files))

    def _download_client(self) -> None:
        """Download a client config, or a WireGuard config in a client's directory."""
        filename = self.path.removeprefix("/clients/")
        parts = filename.split("/")

        # Security: prevent path traversal. Only a client name may be a directory.
        nested_ok = len(parts) == 2 and validate_client_name(parts[0])
        if ".." in filename or not all(parts) or (len(parts) > 1 and not nested_ok):
            self.send_error(400, "Invalid filename")
            return

        file_path = self.clients_dir.joinpath(*parts)

        if not file_path.is_file():
            self.send_error(404, "Client config not found")
            return

        client_ip = self.client_address[0]
        logger.info(
            f"Client config downloaded: {filename}",
            client_ip=client_ip,
        )

        self.send_file(file_path)

    def _render_file_list(self, files: list[Path]) -> str:
        """Render HTML file listing."""
        file_rows = ""
        for f in files:
            stat = f.stat()
            size_kb = stat.st_size / 1024
            mtime = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M")
            name = html.escape(f.relative_to(self.clients_dir).as_posix())
            file_rows += f"""
            <tr>
                <td><a href="/clients/{name}" class="download-link">{name}</a></td>
                <td>{size_kb:.1f} KB</td>
                <td>{mtime}</td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html>
<head>
    <title>VPN Client Downloads</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI",
                Roboto, sans-serif;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
            background: #f5f5f5;
        }}
        .container {{
            background: white;
            border-radius: 8px;
            padding: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #333;
            margin-bottom: 10px;
        }}
        .subtitle {{
            color: #666;
            margin-bottom: 30px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        th, td {{
            text-align: left;
            padding: 12px;
            border-bottom: 1px solid #eee;
        }}
        th {{
            background: #f8f8f8;
            font-weight: 600;
        }}
        .download-link {{
            color: #0066cc;
            text-decoration: none;
            font-weight: 500;
        }}
        .download-link:hover {{
            text-decoration: underline;
        }}
        .footer {{
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid #eee;
            color: #888;
            font-size: 0.9em;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>VPN Client Configurations</h1>
        <p class="subtitle">Download your OpenVPN or WireGuard configuration file, or the .zip with all of them</p>
        <table>
            <thead>
                <tr>
                    <th>Configuration File</th>
                    <th>Size</th>
                    <th>Modified</th>
                </tr>
            </thead>
            <tbody>
                {file_rows}
            </tbody>
        </table>
        <div class="footer">
            <p>Import a .ovpn file into your OpenVPN client application, or a
            WireGuard .conf into the WireGuard app.</p>
        </div>
    </div>
</body>
</html>"""

    def _render_error(self, message: str) -> str:
        """Render HTML error page."""
        return f"""<!DOCTYPE html>
<html>
<head>
    <title>VPN Client Downloads</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI",
                Roboto, sans-serif;
            max-width: 800px;
            margin: 50px auto;
            padding: 20px;
            background: #f5f5f5;
        }}
        .container {{
            background: white;
            border-radius: 8px;
            padding: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            text-align: center;
        }}
        .error {{
            color: #cc0000;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>VPN Client Downloads</h1>
        <p class="error">{message}</p>
    </div>
</body>
</html>"""


class ClientDownloadServer(ThreadingHTTPServer):
    """Threaded server that refuses connections past a fixed number in flight."""

    max_connections = 64

    def __init__(self, *args, tls: ssl.SSLContext | None = None, **kwargs):
        """Build the server and the semaphore that caps its worker threads."""
        super().__init__(*args, **kwargs)
        self._slots = threading.BoundedSemaphore(self.max_connections)
        self._tls = tls

    def get_request(self):
        """Accept a connection, wrapped here because scalo reloads a certificate per connection."""
        request, client_address = super().get_request()
        if self._tls is not None:
            # Handshake on first read, in the connection's thread under the handler
            # timeout, so a silent peer cannot stall the accept loop.
            request = self._tls.wrap_socket(
                request, server_side=True, do_handshake_on_connect=False
            )
        return request, client_address

    def process_request(self, request, client_address):
        """Hand the connection to a thread, or close it when none is free."""
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        """Serve one connection, then free its slot."""
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def start_client_download_server(
    port: int,
    clients_dir: Path,
    auth_token: str = "",
    bind: str = "127.0.0.1",
    tls_cert: str = "",
    tls_key: str = "",
) -> ClientDownloadServer:
    """Start client download server in a background thread.

    Fails closed: refuses to start without a bearer token, since the served
    client configs embed client private keys. Binds to loopback by default. Serves
    TLS when a cert/key pair is supplied, and refuses a lone cert or key rather
    than fall back to plain HTTP. A renewed pair is served with no restart.

    Returns the running server, so a caller can shutdown() and server_close() it.
    """
    if not auth_token:
        raise ValueError(
            "client download server requires CULVERT_CLIENT_DOWNLOAD_TOKEN;"
            " refusing to serve private-key configs without authentication"
        )
    if bool(tls_cert) != bool(tls_key):
        raise ValueError(
            "CULVERT_CLIENT_DOWNLOAD_TLS_CERT and CULVERT_CLIENT_DOWNLOAD_TLS_KEY"
            " must be set together; refusing to send the bearer token and"
            " private-key configs over plain HTTP"
        )

    ClientDownloadHandler.clients_dir = clients_dir
    ClientDownloadHandler.auth_token = auth_token

    tls = None
    if tls_cert:
        tls = server_ssl_context(
            cert_file=tls_cert,
            key_file=tls_key,
            exception=DOWNLOAD_TLS_EXCEPTION,
            connection="client-download",
        )

    try:
        server = ClientDownloadServer((bind, port), ClientDownloadHandler, tls=tls)
    except OSError as e:
        logger.error(f"Failed to start client download server on port {port}: {e}")
        raise

    logger.info(
        "Client download server started",
        bind=bind,
        port=port,
        scheme="https" if tls else "http",
        clients_dir=str(clients_dir),
    )

    def run_server():
        try:
            server.serve_forever()
        except Exception as e:
            logger.error(f"Client download server error: {e}")

    thread = threading.Thread(target=run_server, daemon=True)
    thread.start()
    return server
