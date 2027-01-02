"""Inside the evaluation network namespace only, forward loopback connections to the mounted HTTP proxy socket.
The host proxy owns the destination allowlist. No request data or keys are logged. See docs/model-eval-runbook.md.
"""

from __future__ import annotations

import os
import select
import socket
import socketserver
import subprocess
import sys
import threading


class Relay(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        with socket.socket(socket.AF_UNIX) as upstream:
            upstream.connect("/proxy.sock")
            peers = {self.request: upstream, upstream: self.request}
            while ready := select.select(list(peers), [], [], 300)[0]:
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    peers[source].sendall(data)


def main() -> int:
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay) as server:
        address = f"http://127.0.0.1:{server.server_address[1]}"
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = dict(os.environ, HTTP_PROXY=address, HTTPS_PROXY=address, http_proxy=address, https_proxy=address)
        return subprocess.run(sys.argv[1:], env=env, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
