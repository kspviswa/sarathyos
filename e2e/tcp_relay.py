#!/usr/bin/env python3
"""A minimal TCP relay between stdio and a TCP address.

Used by the screenshot harness to reach the SC daemon's control surface, which is
bound to the *namespace's* loopback (spec section 8.5: the control surface is
loopback-only, and inside a network namespace "loopback" is the namespace's own).

The host side runs :func:`serve`, accepting connections on ``127.0.0.1:<port>``
and, for each one, re-entering the namespace with ``nsenter`` and running this
same file in *stdio* mode. So the browser talks plain HTTP to a host loopback
port and the daemon still sees only a loopback client — its policy is not relaxed
for the convenience of taking a picture of it.

    # host
    python3 tcp_relay.py --serve 17872 --nsenter "nsenter --user --net --target PID \\
        --preserve-credentials -- python3 tcp_relay.py --connect 127.0.0.1:17871"

    # inside (what --nsenter runs)
    python3 tcp_relay.py --connect 127.0.0.1:17871
"""

from __future__ import annotations

import argparse
import os
import selectors
import socket
import subprocess
import sys
import threading


def relay_stdio(address: str) -> int:
    """Copy bytes between stdin/stdout and a TCP connection, bidirectionally.

    Uses ``selectors`` rather than two threads so there is exactly one place that
    owns the socket, which matters when the peer is a browser holding an HTTP
    keep-alive connection.
    """
    host, _, port = address.rpartition(":")
    try:
        upstream = socket.create_connection((host, int(port)), timeout=10)
    except OSError as exc:
        sys.stderr.write(f"relay: cannot connect to {address}: {exc}\n")
        return 1
    upstream.settimeout(None)

    stdout = sys.stdout.buffer
    sel = selectors.DefaultSelector()
    sel.register(upstream, selectors.EVENT_READ, "socket")
    # fd 0 is the accepted client socket, handed in by the host-side relay.
    sel.register(0, selectors.EVENT_READ, "stdin")

    try:
        while True:
            for key, _mask in sel.select(timeout=30):
                if key.data == "socket":
                    chunk = upstream.recv(65536)
                    if not chunk:
                        return 0
                    stdout.write(chunk)
                    stdout.flush()
                else:
                    # os.read, not sys.stdin.buffer.read: a buffered read loops
                    # until it has the full requested size, which on a socket would
                    # block until the peer happened to send that much.
                    chunk = os.read(0, 65536)
                    if not chunk:
                        return 0
                    upstream.sendall(chunk)
    except (BrokenPipeError, ConnectionResetError, OSError):
        return 0
    finally:
        sel.close()
        upstream.close()
    return 0


def serve(port: int, nsenter_cmd: str) -> int:
    """Accept connections and hand each one to a fresh ``nsenter`` relay."""
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(16)
    sys.stderr.write(f"relay: http://127.0.0.1:{port} → {nsenter_cmd}\n")
    sys.stderr.flush()

    def handle(client: socket.socket) -> None:
        try:
            proc = subprocess.Popen(
                nsenter_cmd.split(),
                stdin=client.fileno(),
                stdout=client.fileno(),
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
        except OSError as exc:
            sys.stderr.write(f"relay: cannot spawn nsenter: {exc}\n")
            client.close()
            return
        client.close()
        proc.wait()

    try:
        while True:
            client, _addr = listener.accept()
            thread = threading.Thread(target=handle, args=(client,), daemon=True)
            thread.start()
    except KeyboardInterrupt:
        return 0
    finally:
        listener.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--serve", type=int, help="host port to listen on")
    group.add_argument("--connect", help="address to relay stdio to, host:port")
    parser.add_argument("--nsenter", help="command used by --serve, one argument per token")
    args = parser.parse_args()

    if args.connect:
        return relay_stdio(args.connect)
    if not args.nsenter:
        parser.error("--serve requires --nsenter")
    return serve(args.serve, args.nsenter)


if __name__ == "__main__":
    sys.exit(main())
