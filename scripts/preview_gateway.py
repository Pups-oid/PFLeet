"""Local preview gateway: serves the built frontend and proxies /api to the backend.

This is a Docker-free alternative for a quick look at the UI:
    python scripts/preview_gateway.py            # http://127.0.0.1:9999

Environment:
    PFLEET_BACKEND_URL  backend origin (default http://127.0.0.1:8000)
    PFLEET_HOST         bind host (default 127.0.0.1)
    PFLEET_PORT         bind port (default 9999)
"""

from __future__ import annotations

import http.server
import mimetypes
import os
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "frontend" / "dist"
BACKEND = os.environ.get("PFLEET_BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")
HOST = os.environ.get("PFLEET_HOST", "127.0.0.1")
PORT = int(os.environ.get("PFLEET_PORT", "9999"))
TLS_ENABLED = os.environ.get("PFLEET_TLS", "1").lower() not in ("0", "false", "no")
CERT_ENV = os.environ.get("PFLEET_TLS_CERT", "")
KEY_ENV = os.environ.get("PFLEET_TLS_KEY", "")

HOP_HEADERS = {
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-encoding",
    "content-length",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "upgrade",
}


def ensure_certificate() -> tuple[Path, Path]:
    """Use provided cert/key or generate a self-signed dev certificate."""
    if CERT_ENV and KEY_ENV and Path(CERT_ENV).is_file() and Path(KEY_ENV).is_file():
        return Path(CERT_ENV), Path(KEY_ENV)
    cert_dir = Path(
        os.environ.get("PFLEET_CERT_DIR", str(ROOT / ".tmp" / "preview-certs"))
    )
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / "pfleet.crt"
    key_path = cert_dir / "pfleet.key"
    if cert_path.is_file() and key_path.is_file():
        return cert_path, key_path
    try:
        import ipaddress

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(
            "Для HTTPS нужна библиотека cryptography или готовые PFLEET_TLS_CERT/PFLEET_TLS_KEY"
        ) from exc
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Pfleet local preview"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True
        )
        .sign(key, hashes.SHA256())
    )
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args: object) -> None:  # quiet access log
        sys.stderr.write("[gateway] " + (fmt % args) + "\n")

    def _security_headers(self, *, html: bool = False) -> None:
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        if html:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; "
                "style-src 'self' 'unsafe-inline'; script-src 'self'; "
                "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'",
            )

    def _proxy(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else None
        headers = {
            key: value
            for key, value in self.headers.items()
            if key.lower() not in HOP_HEADERS
            and key.lower() not in ("host", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host")
        }
        headers["X-Forwarded-For"] = self.client_address[0]
        headers["X-Forwarded-Proto"] = "https" if getattr(self.server, "ssl_context", None) else "http"
        headers["X-Forwarded-Host"] = self.headers.get("host", "")
        request = urllib.request.Request(
            BACKEND + self.path, data=body, headers=headers, method=self.command
        )
        try:
            response = urllib.request.urlopen(request, timeout=180)
            status = response.status
            response_headers = response.headers
            data = response.read()
        except urllib.error.HTTPError as exc:
            status = exc.code
            response_headers = exc.headers
            data = exc.read()
        except Exception as exc:  # noqa: BLE001
            data = (
                '{"detail":"backend unavailable: ' + str(exc).replace('"', "'") + '"}'
            ).encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self._security_headers()
            self.end_headers()
            self.wfile.write(data)
            return
        self.send_response(status)
        for key, value in response_headers.items():
            if key.lower() in HOP_HEADERS or key.lower() == "server":
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self._security_headers()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _serve_static(self) -> None:
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        rel = "index.html" if path == "/" else path.lstrip("/")
        dist_root = DIST.resolve()
        candidate = (dist_root / rel).resolve()
        if not candidate.is_relative_to(dist_root):
            self.send_error(403)
            return
        if not candidate.is_file():
            candidate = dist_root / "index.html"
        data = candidate.read_bytes()
        content_type = mimetypes.guess_type(str(candidate))[0] or "application/octet-stream"
        if candidate.suffix == ".js":
            content_type = "text/javascript"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self._security_headers(html=candidate.suffix == ".html")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _dispatch(self) -> None:
        if self.path.startswith("/api/") or self.path == "/api":
            self._proxy()
        elif self.command in ("GET", "HEAD"):
            self._serve_static()
        else:
            self.send_error(405)

    do_GET = _dispatch
    do_HEAD = _dispatch
    do_POST = _dispatch
    do_PATCH = _dispatch
    do_PUT = _dispatch
    do_DELETE = _dispatch
    do_OPTIONS = _dispatch


class PreviewServer(http.server.ThreadingHTTPServer):
    """Threaded HTTP(S) server with per-connection TLS handshake.

    Wrapping the listening socket directly would make accept() perform the TLS
    handshake in the single accept loop, so one slow connection blocks every
    other client. Here the handshake runs inside the per-connection thread.
    """

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[http.server.BaseHTTPRequestHandler],
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.ssl_context = ssl_context
        super().__init__(server_address, handler)

    def process_request_thread(self, request, client_address) -> None:  # type: ignore[override]
        if self.ssl_context is not None:
            try:
                request.settimeout(10)
                request = self.ssl_context.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError) as exc:
                sys.stderr.write(f"[gateway] TLS handshake failed: {exc}\n")
                try:
                    request.close()
                except OSError:
                    pass
                return
        try:
            request.settimeout(60)
        except OSError:
            pass
        super().process_request_thread(request, client_address)


def main() -> None:
    if not (DIST / "index.html").is_file():
        raise SystemExit(
            f"Frontend build not found at {DIST}. Run 'pnpm run build' in frontend/ first."
        )
    scheme = "http"
    ssl_context: ssl.SSLContext | None = None
    if TLS_ENABLED:
        cert_path, key_path = ensure_certificate()
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        scheme = "https"
    server = PreviewServer((HOST, PORT), Handler, ssl_context=ssl_context)
    print(f"Pfleet preview: {scheme}://{HOST}:{PORT}  (API -> {BACKEND})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
