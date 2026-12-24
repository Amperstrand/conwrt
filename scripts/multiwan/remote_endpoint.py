#!/usr/bin/env python3
"""Tiny HTTP(+UDP) test endpoint for multi-WAN benchmarks.

This is the "other end" of a physical multi-WAN test: run it on a remote
Linux box (for example a VPS) so every uplink can be measured against one
stable destination:

* ``GET /probe``               — fast 200 reply (probe loops)
* ``GET /bulk?bytes=N``        — bulk transfer for throughput tests
* ``GET /slow?chunks=C&interval=S`` — slow chunked transfer
* UDP datagrams on ``--udp-port`` are echoed and sequence-logged.

It is deliberately dependency-free (stdlib only) so it can be dropped onto
any host with python3. Run it under your service manager, or with::

    setsid nohup python3 remote_endpoint.py \
        --http-port 18080 --udp-port 18081 \
        --pidfile /run/multiwan-endpoint.pid \
        >/var/log/multiwan-endpoint.log 2>&1 &

Stop with ``kill $(cat /run/multiwan-endpoint.pid)``.
"""
from __future__ import annotations

import argparse
import http.server
import os
import signal
import socket
import socketserver
import sys
import threading
import time
import urllib.parse


class _HTTP(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "multiwan-endpoint/1"

    def _plain(self, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        try:
            self._route()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True

    def _route(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/probe":
            self._plain(b"ok\n")
            return
        if parsed.path == "/bulk":
            size = max(1, int(query.get("bytes", ["65536"])[0]))
            payload = b"x" * 65536
            self.send_response(200)
            self.send_header("Content-Length", str(size))
            self.end_headers()
            remaining = size
            while remaining > 0:
                n = min(remaining, len(payload))
                self.wfile.write(payload[:n])
                remaining -= n
            return
        if parsed.path == "/slow":
            chunks = int(query.get("chunks", ["20"])[0])
            interval = float(query.get("interval", ["0.5"])[0])
            body = b"chunk"
            self.send_response(200)
            self.send_header("Content-Length", str(chunks * len(body)))
            self.end_headers()
            for _ in range(chunks):
                self.wfile.write(body)
                self.wfile.flush()
                time.sleep(interval)
            return
        self.send_error(404)

    def log_message(self, *args) -> None:
        pass


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class UdpEcho(threading.Thread):
    def __init__(self, port: int, log: str | None = None):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", port))
        self.sock.settimeout(0.5)
        self.log_path = log
        self._stop = threading.Event()

    def run(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            if self.log_path:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(f"{time.time()} {addr[0]} {data.decode('utf-8', 'replace').strip()}\n")
            try:
                self.sock.sendto(data, addr)
            except OSError:
                pass


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--http-port", type=int, default=18080)
    ap.add_argument("--udp-port", type=int, default=None, help="optional UDP echo port")
    ap.add_argument("--udp-log", default=None, help="append received UDP sequences to this file")
    ap.add_argument("--pidfile", default=None)
    args = ap.parse_args()

    if args.pidfile:
        with open(args.pidfile, "w", encoding="utf-8") as fh:
            fh.write(str(os.getpid()))

    udp = UdpEcho(args.udp_port, args.udp_log) if args.udp_port else None
    if udp:
        udp.start()

    srv = _Server(("0.0.0.0", args.http_port), _HTTP)

    def _shutdown(signum, _frame):  # noqa: ANN001
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    print(f"multiwan-endpoint listening on :{args.http_port}"
          + (f" udp:{args.udp_port}" if udp else ""), flush=True)
    srv.serve_forever()
    if udp:
        udp._stop.set()
    if args.pidfile and os.path.exists(args.pidfile):
        os.unlink(args.pidfile)
    return 0


if __name__ == "__main__":
    sys.exit(main())
