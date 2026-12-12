#!/usr/bin/env python3
"""Latency Radar: serves the dashboard and streams observer output.

  python3 dashboard/server.py [--live FILE] [--results DIR] [--port 8000]

  /                  the dashboard page (index.html)
  /api/files         result files available for replay (under --results)
  /api/file?name=X   one result file, as written by the observer
  /api/live          the --live file, streamed line by line (Server-Sent
                     Events) while the observer keeps appending to it
  /api/syscalls      syscall number -> name, from the system headers

Only files under --results and the single --live file can be read.
Standard library only.
"""

import argparse
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
UNISTD_HEADERS = ["/usr/include/asm/unistd_64.h",
                  "/usr/include/x86_64-linux-gnu/asm/unistd_64.h"]
POLL_SEC = 0.1
KEEPALIVE_SEC = 5.0


def load_syscall_names():
    for path in UNISTD_HEADERS:
        try:
            with open(path) as f:
                text = f.read()
        except OSError:
            continue
        return {int(nr): name for name, nr in
                re.findall(r"#define __NR_(\w+)\s+(\d+)", text)}
    return {}


def list_results(results_dir):
    files = []
    for root, _, names in os.walk(results_dir):
        for name in names:
            if name.endswith(".json"):
                path = os.path.join(root, name)
                files.append(os.path.relpath(path, results_dir))
    return sorted(files)


class Handler(BaseHTTPRequestHandler):
    server_version = "LatencyRadar/1.0"

    def log_message(self, fmt, *args):
        pass  # keep the terminal quiet during the demo

    def send_body(self, status, body, content_type):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj, status=200):
        self.send_body(status, json.dumps(obj), "application/json")

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        cfg = self.server.cfg

        if url.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                self.send_body(200, f.read(), "text/html; charset=utf-8")
        elif url.path == "/api/files":
            self.send_json({"files": list_results(cfg.results),
                            "live": os.path.basename(cfg.live)
                            if cfg.live else None})
        elif url.path == "/api/file":
            self.serve_result(query.get("name", [""])[0])
        elif url.path == "/api/syscalls":
            self.send_json(cfg.syscall_names)
        elif url.path == "/api/live":
            if not cfg.live:
                self.send_json({"error": "server started without --live"},
                               404)
            else:
                self.stream_live(cfg.live)
        else:
            self.send_json({"error": "not found"}, 404)

    def serve_result(self, name):
        root = os.path.realpath(self.server.cfg.results)
        path = os.path.realpath(os.path.join(root, name))
        if (not name or os.path.commonpath([root, path]) != root
                or not path.endswith(".json") or not os.path.isfile(path)):
            self.send_json({"error": "unknown result file"}, 404)
            return
        with open(path, "rb") as f:
            self.send_body(200, f.read(), "text/plain; charset=utf-8")

    def stream_live(self, path):
        """Send every line of the file, then keep following it (like
        tail -f). A file that shrinks was restarted by a new observer."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        f, pos, partial = None, 0, ""
        last_sent = time.monotonic()
        try:
            while True:
                if f is None:
                    try:
                        f = open(path)
                        pos, partial = 0, ""
                    except OSError:
                        time.sleep(POLL_SEC * 5)
                        self.keepalive_if_due(last_sent)
                        continue
                try:
                    size = os.path.getsize(path)
                except OSError:
                    size = 0
                if size < pos:  # truncated: observer restarted with -o
                    f.close()
                    f = None
                    self.wfile.write(b"event: reset\ndata: {}\n\n")
                    self.wfile.flush()
                    continue
                chunk = f.read()
                if chunk:
                    pos = f.tell()
                    partial += chunk
                    *lines, partial = partial.split("\n")
                    out = "".join(f"data: {line}\n\n" for line in lines
                                  if line.strip())
                    if out:
                        self.wfile.write(out.encode())
                        self.wfile.flush()
                        last_sent = time.monotonic()
                else:
                    time.sleep(POLL_SEC)
                    if self.keepalive_if_due(last_sent):
                        last_sent = time.monotonic()
        except (BrokenPipeError, ConnectionResetError):
            pass  # the browser went away
        finally:
            if f:
                f.close()

    def keepalive_if_due(self, last_sent):
        if time.monotonic() - last_sent < KEEPALIVE_SEC:
            return False
        self.wfile.write(b": keepalive\n\n")
        self.wfile.flush()
        return True


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--live", help="observer output file to follow "
                        "(the path given to observer -o)")
    parser.add_argument("--results", default=os.path.join(HERE, "..",
                                                          "results"),
                        help="folder with result files for replay")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    cfg = parser.parse_args()
    cfg.syscall_names = load_syscall_names()

    server = ThreadingHTTPServer((cfg.host, cfg.port), Handler)
    server.daemon_threads = True
    server.cfg = cfg
    print(f"Latency Radar on http://{cfg.host}:{cfg.port}/"
          f"  (replay: {os.path.realpath(cfg.results)}"
          f"{', live: ' + cfg.live if cfg.live else ''})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
