import argparse
import socket
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


WEB_ROOT = Path(__file__).parent / "web"


class StaticAppHandler(SimpleHTTPRequestHandler):
    """Serve web assets with restrictive headers and reject write requests."""

    def __init__(self, *args, **kwargs):
        """Serve requests from the project's static web directory."""
        super().__init__(*args, directory=str(WEB_ROOT), **kwargs)

    def end_headers(self):
        """Attach browser security headers to each static-file response."""
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'; "
            "style-src 'self'; "
            "connect-src 'self'; "
            "img-src 'self' data:; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self'",
        )
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def do_POST(self):
        """Reject POST requests because this server provides no API."""
        self.send_error(405, "This server only serves static files.")


def get_lan_address():
    """Return the outbound LAN interface address used by this machine."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as connection:
            connection.connect(("192.0.2.1", 80))
            return connection.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def main():
    """Start the read-only static server on all network interfaces."""
    parser = argparse.ArgumentParser(description="Serve the password tool on your local network.")
    parser.add_argument("--port", type=int, default=8765, help="port to serve on (default: 8765)")
    args = parser.parse_args()

    if not WEB_ROOT.is_dir():
        parser.error(f"Web app folder not found: {WEB_ROOT}")

    server = ThreadingHTTPServer(("0.0.0.0", args.port), StaticAppHandler)
    print(f"Local: http://127.0.0.1:{args.port}", flush=True)
    print(f"LAN:   http://{get_lan_address()}:{args.port}", flush=True)
    print("Keep this server on a trusted private network; do not port-forward it.", flush=True)
    print("The server only serves static files; password operations run in each browser.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping LAN server.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()