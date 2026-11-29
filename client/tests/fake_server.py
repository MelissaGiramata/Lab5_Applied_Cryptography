"""A tiny local server on 127.0.0.1 for automated tests only."""

import json
import socket
import struct
import threading
import time


def _recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def frame(header, payload=b""):
    header = dict(header, payload_len=len(payload))
    hb = json.dumps(header).encode()
    return struct.pack(">I", len(hb)) + hb + payload


class FakeServer:
    """handler(request_header) -> bytes to send (already framed), or None to send nothing.
    If `delay` is set the server waits that long before replying (for timeout tests).
    If `close_after` is set only that many bytes are sent, then the connection closes."""

    def __init__(self, handler, delay=0, close_after=None):
        self.handler = handler
        self.delay = delay
        self.close_after = close_after
        self.requests = []
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop = True
        self._sock.close()

    def _serve(self):
        while not self._stop:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        try:
            with conn:
                (hlen,) = struct.unpack(">I", _recv_exact(conn, 4))
                header = json.loads(_recv_exact(conn, hlen))
                _recv_exact(conn, header.get("payload_len", 0))
                self.requests.append(header)
                if self.delay:
                    time.sleep(self.delay)
                data = self.handler(header)
                if data is not None:
                    if self.close_after is not None:
                        data = data[:self.close_after]
                    conn.sendall(data)
        except Exception:
            pass
