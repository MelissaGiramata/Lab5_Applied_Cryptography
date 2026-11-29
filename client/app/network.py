"""Talk to the crypto server (spec sections 3, 4, 10). Only this module uses sockets."""

import json
import socket
import struct

from errors import NetworkError

DEFAULT_TIMEOUT = 30
NO_CERT_DETAIL = "no certificate for that user"
_MAX_REPLY_HEADER = 65536
_MAX_PAYLOAD = 1_048_576


def recv_exact(sock, n):
    """Read exactly n bytes (loops until done; error if the connection closes early)."""
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise NetworkError("connection closed before the full reply arrived")
        buf += chunk
    return bytes(buf)


def build_message(header, payload=b""):
    """4-byte big-endian header length + compact UTF-8 JSON header + payload."""
    header = dict(header, payload_len=len(payload))
    hb = json.dumps(header, separators=(",", ":")).encode("utf-8")
    if len(hb) > 1000:
        raise NetworkError("request header is longer than 1000 bytes")
    return struct.pack(">I", len(hb)) + hb + payload


def exchange(host, port, header, payload=b"", timeout=DEFAULT_TIMEOUT):
    """One connection, one request, one reply. Returns (reply_header, payload_bytes)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(build_message(header, payload))
            (rlen,) = struct.unpack(">I", recv_exact(s, 4))
            if rlen == 0 or rlen > _MAX_REPLY_HEADER:
                raise NetworkError("invalid reply from server (bad header length)")
            raw = recv_exact(s, rlen)
            try:
                reply = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise NetworkError("invalid reply from server (header is not JSON)") from None
            if not isinstance(reply, dict):
                raise NetworkError("invalid reply from server (header is not an object)")
            plen = reply.get("payload_len", 0)
            if (isinstance(plen, bool) or not isinstance(plen, int)
                    or not 0 <= plen <= _MAX_PAYLOAD):
                raise NetworkError("invalid reply from server (bad payload length)")
            return reply, recv_exact(s, plen)
    except socket.timeout:
        raise NetworkError("the crypto server did not answer in time (timeout)") from None
    except OSError as exc:      # includes ConnectionError and socket.gaierror
        raise NetworkError(f"cannot reach the crypto server: {exc}") from None


def get_certificate(host, port, my_username, recipient, timeout=DEFAULT_TIMEOUT):
    """Ask for recipient's certificate; return the raw certificate bytes."""
    header = {"type": "get_certificate", "username": my_username, "cert_username": recipient}
    reply, data = exchange(host, port, header, timeout=timeout)
    kind = reply.get("type")
    if kind == "certificate_result":
        if not data:
            raise NetworkError("the server returned an empty certificate")
        return data
    if kind == "error":
        if reply.get("detail") == NO_CERT_DETAIL:
            raise NetworkError("no certificate for that user")
        raise NetworkError("server rejected the request (cause unknown)")
    raise NetworkError("invalid reply from server (unexpected reply type)")
