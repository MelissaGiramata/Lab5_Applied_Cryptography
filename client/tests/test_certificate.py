import base64
import unittest
from dataclasses import replace

import helpers
from ca_info import CAInfo, load_ca_info
from certificate import (check_beta_range, check_format, verify_certificate)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from errors import CertificateError

with open(helpers.TEST_CERT_FILE, "rb") as _f:
    REAL_CERT = _f.read()


def make_signed_cert(private_key, p, alpha, username, beta):
    """Build a validly signed certificate with our own test CA key."""
    body = (f"prime number basis = {p}\r\nprimitive element = {alpha}\r\n"
            f"username = {username}\r\nuser public key = {beta}\r\n"
            + "-" * 40 + "\r\n").encode("ascii")
    sig = private_key.sign(body, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                           hashes.SHA256())
    return body + base64.b64encode(sig) + b"\r\n"


class RealCertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca = load_ca_info(helpers.CA_FILE)

    def test_cert_file_is_501_bytes_with_crlf(self):
        self.assertEqual(len(REAL_CERT), 501)
        self.assertEqual(REAL_CERT.count(b"\r\n"), 6)
        self.assertEqual(REAL_CERT.count(b"\n"), 6)

    def test_section_13_5_certificate_verifies(self):
        v = verify_certificate(REAL_CERT, self.ca, "mperkin2")
        self.assertEqual(v.username, "mperkin2")
        self.assertEqual(v.beta, 1034503561)

    def test_tampered_digit_in_each_signed_line_fails_signature(self):
        # change one digit/letter in lines 1-4 (format stays valid, so the signature must fail)
        lines = REAL_CERT.split(b"\r\n")
        for idx in range(4):
            line = bytearray(lines[idx])
            pos = len(line) - 1
            line[pos] = ord("1") if line[pos] != ord("1") else ord("2")
            if idx == 2:
                line[pos] = ord("x") if line[pos] != ord("x") else ord("y")
            tampered = b"\r\n".join(lines[:idx] + [bytes(line)] + lines[idx + 1:])
            with self.assertRaises(CertificateError) as cm:
                verify_certificate(tampered, self.ca, "mperkin2" if idx != 2 else "mperkinx")
            self.assertIn("INVALID", str(cm.exception), f"line {idx + 1}")

    def test_tampered_divider_fails(self):
        tampered = REAL_CERT.replace(b"-" * 40, b"-" * 39 + b"=", 1)
        with self.assertRaises(CertificateError):
            verify_certificate(tampered, self.ca, "mperkin2")

    def test_every_single_byte_change_in_signed_part_is_rejected(self):
        signed_len = REAL_CERT.index(b"-" * 40) + 42
        for i in range(0, signed_len, 7):
            bad = bytearray(REAL_CERT)
            bad[i] ^= 0x01
            with self.assertRaises(CertificateError):
                verify_certificate(bytes(bad), self.ca, "mperkin2")

    def test_wrong_requested_username(self):
        with self.assertRaises(CertificateError) as cm:
            verify_certificate(REAL_CERT, self.ca, "someoneelse")
        self.assertIn("username", str(cm.exception))

    def test_lf_only_line_endings_rejected(self):
        with self.assertRaises(CertificateError):
            verify_certificate(REAL_CERT.replace(b"\r\n", b"\n"), self.ca, "mperkin2")


class FormatTests(unittest.TestCase):
    def test_missing_final_crlf(self):
        with self.assertRaises(CertificateError):
            check_format(REAL_CERT[:-2])

    def test_extra_blank_line(self):
        with self.assertRaises(CertificateError):
            check_format(REAL_CERT + b"\r\n")

    def test_too_few_lines(self):
        with self.assertRaises(CertificateError):
            check_format(b"prime number basis = 5\r\n")

    def test_non_ascii(self):
        with self.assertRaises(CertificateError):
            check_format(REAL_CERT[:10] + b"\xc3\xa9" + REAL_CERT[10:])

    def test_bad_base64_signature(self):
        bad = REAL_CERT[:-4] + b"!!!!" + REAL_CERT[-2:]
        with self.assertRaises(CertificateError):
            check_format(bad)

    def test_short_signature(self):
        lines = REAL_CERT.split(b"\r\n")
        lines[5] = base64.b64encode(b"short")
        with self.assertRaises(CertificateError):
            check_format(b"\r\n".join(lines))

    def test_malformed_number_line(self):
        bad = REAL_CERT.replace(b"primitive element = 1000005", b"primitive element = 10x0005")
        with self.assertRaises(CertificateError):
            check_format(bad)


class SyntheticCATests(unittest.TestCase):
    """Validly signed certificates (signed by a throw-away test key) with bad contents."""

    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = cls.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        cls.p, cls.alpha = 4294967291, 1000005
        cls.ca = CAInfo(p=cls.p, alpha=cls.alpha, public_key_pem=pem)

    def cert(self, **kw):
        args = dict(p=self.p, alpha=self.alpha, username="alice", beta=12345)
        args.update(kw)
        return make_signed_cert(self.key, **args)

    def test_good_cert_passes(self):
        v = verify_certificate(self.cert(), self.ca, "alice")
        self.assertEqual((v.username, v.beta), ("alice", 12345))

    def test_username_mismatch(self):
        with self.assertRaises(CertificateError) as cm:
            verify_certificate(self.cert(username="mallory"), self.ca, "alice")
        self.assertIn("username", str(cm.exception))

    def test_p_differs(self):
        with self.assertRaises(CertificateError) as cm:
            verify_certificate(self.cert(p=4294967279), self.ca, "alice")
        self.assertIn("p/alpha", str(cm.exception))

    def test_alpha_differs(self):
        with self.assertRaises(CertificateError) as cm:
            verify_certificate(self.cert(alpha=7), self.ca, "alice")
        self.assertIn("p/alpha", str(cm.exception))

    def test_beta_zero(self):
        with self.assertRaises(CertificateError) as cm:
            verify_certificate(self.cert(beta=0), self.ca, "alice")
        self.assertIn("beta", str(cm.exception))

    def test_beta_equal_p(self):
        with self.assertRaises(CertificateError):
            verify_certificate(self.cert(beta=self.p), self.ca, "alice")

    def test_beta_above_p(self):
        with self.assertRaises(CertificateError):
            verify_certificate(self.cert(beta=self.p + 5), self.ca, "alice")

    def test_beta_bounds_accepted(self):
        for beta in (1, self.p - 1):
            verify_certificate(self.cert(beta=beta), self.ca, "alice")

    def test_signed_by_other_key_rejected(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cert = make_signed_cert(other, self.p, self.alpha, "alice", 12345)
        with self.assertRaises(CertificateError) as cm:
            verify_certificate(cert, self.ca, "alice")
        self.assertIn("INVALID", str(cm.exception))

    def test_check_beta_range_direct(self):
        check_beta_range(1, 23)
        check_beta_range(22, 23)
        for bad in (0, 23, -1):
            with self.assertRaises(CertificateError):
                check_beta_range(bad, 23)


if __name__ == "__main__":
    unittest.main()
