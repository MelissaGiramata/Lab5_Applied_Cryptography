import json
import socket
import struct
import unittest

import helpers
from errors import NetworkError
from fake_server import FakeServer, frame
from network import build_message, get_certificate, recv_exact

with open(helpers.TEST_CERT_FILE, "rb") as _f:
    CERT = _f.read()


class FramingTests(unittest.TestCase):
    def test_spec_get_key_framing_vector(self):
        # spec section 9: the 57-byte header gets the prefix 00 00 00 39
        msg = build_message({"type": "get_key", "username": "student01"})
        expected_hex = ("000000397b2274797065223a226765745f6b6579222c22757365726e616d65223a22"
                        "73747564656e743031222c227061796c6f61645f6c656e223a307d")
        self.assertEqual(msg.hex(), expected_hex)

    def test_get_certificate_header(self):
        msg = build_message({"type": "get_certificate", "username": "u",
                             "cert_username": "mperkin2"})
        (hlen,) = struct.unpack(">I", msg[:4])
        self.assertEqual(hlen, len(msg) - 4)
        self.assertEqual(json.loads(msg[4:]),
                         {"type": "get_certificate", "username": "u",
                          "cert_username": "mperkin2", "payload_len": 0})

    def test_recv_exact_loops_over_small_chunks(self):
        a, b = socket.socketpair()
        with a, b:
            for i in range(10):
                b.sendall(bytes([i]))
            self.assertEqual(recv_exact(a, 10), bytes(range(10)))

    def test_recv_exact_closed_early(self):
        a, b = socket.socketpair()
        b.sendall(b"abc")
        b.close()
        with a:
            with self.assertRaises(NetworkError):
                recv_exact(a, 10)


class GetCertificateTests(unittest.TestCase):
    def ask(self, server, timeout=5):
        return get_certificate("127.0.0.1", server.port, "me.user", "mperkin2", timeout=timeout)

    def test_certificate_result_returns_exact_bytes(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
            self.assertEqual(self.ask(s), CERT)
            req = s.requests[0]
            self.assertEqual(req["type"], "get_certificate")
            self.assertEqual(req["username"], "me.user")
            self.assertEqual(req["cert_username"], "mperkin2")

    def test_no_certificate_message(self):
        with FakeServer(lambda h: frame({"type": "error",
                                         "detail": "no certificate for that user"})) as s:
            with self.assertRaises(NetworkError) as cm:
                self.ask(s)
            self.assertEqual(str(cm.exception), "no certificate for that user")

    def test_generic_error_message(self):
        with FakeServer(lambda h: frame({"type": "error",
                                         "detail": "error processing request"})) as s:
            with self.assertRaises(NetworkError) as cm:
                self.ask(s)
            self.assertIn("server rejected the request", str(cm.exception))
            self.assertNotIn("no certificate", str(cm.exception))

    def test_truncated_reply(self):
        data = frame({"type": "certificate_result"}, CERT)
        with FakeServer(lambda h: data, close_after=len(data) - 100) as s:
            with self.assertRaises(NetworkError):
                self.ask(s)

    def test_garbage_reply(self):
        bad = struct.pack(">I", 5) + b"notjs"
        with FakeServer(lambda h: bad) as s:
            with self.assertRaises(NetworkError) as cm:
                self.ask(s)
            self.assertIn("invalid reply", str(cm.exception))

    def test_unexpected_reply_type(self):
        with FakeServer(lambda h: frame({"type": "key_result", "key": "x"})) as s:
            with self.assertRaises(NetworkError) as cm:
                self.ask(s)
            self.assertIn("invalid reply", str(cm.exception))

    def test_timeout(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT), delay=2) as s:
            with self.assertRaises(NetworkError) as cm:
                self.ask(s, timeout=0.3)
            self.assertIn("timeout", str(cm.exception))

    def test_cannot_connect(self):
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()                      # nothing listens here now
        with self.assertRaises(NetworkError) as cm:
            get_certificate("127.0.0.1", port, "me", "mperkin2", timeout=10)
        # Windows can take ~2 s to refuse a connection; either message is a clean NetworkError
        self.assertTrue("cannot reach" in str(cm.exception) or "timeout" in str(cm.exception))


if __name__ == "__main__":
    unittest.main()
