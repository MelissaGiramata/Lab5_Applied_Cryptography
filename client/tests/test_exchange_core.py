"""Parts A2 and B on the plain functions of exchange_core (R66-R86, R91). All offline.

A throwaway private key is generated in each test: a random a, beta = alpha^a mod p, with
p and alpha from the CA file. No real private key is needed (except the one skipped test).
"""

import base64
import os
import secrets
import tempfile
import unittest
from unittest import mock

import helpers
import aes_key
import elgamal
import elgamal_decrypt
import exchange_core
import file_crypto
from ca_info import load_ca_info
from certificate import check_format, verify_certificate
from errors import ClientError, DecryptionError, StoreError, ValidationError

CA = load_ca_info(helpers.CA_FILE)
PLAINTEXT = b"Secret report\r\nline two\x00\xff binary tail " * 20


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.results = os.path.join(self.dir, "results")
        self.asked = []
        self.answer = True

        self.a = 1000 + secrets.randbelow(CA.p - 2000)
        self.beta = pow(CA.alpha, self.a, CA.p)
        self.key = aes_key.new_aes_key()
        self.text = aes_key.to_base64_text(self.key)
        self.lines = elgamal.encrypt_text(self.text, CA.alpha, self.beta, CA.p)
        self.key_blob = elgamal.join_lines(self.lines)

        self.private_file = self.write("private.txt", f"{self.a}\n".encode())
        self.elgamal_file = self.write("key.elgamal.txt", self.key_blob)
        self.enc_blob = file_crypto.encrypt_file_bytes(self.key, PLAINTEXT)
        self.enc_file = self.write("report.bin.enc", self.enc_blob)
        self.aes_file = self.write("aes_key_for_bob.txt", self.text.encode("ascii"))
        self.src_file = self.write("report.txt", PLAINTEXT)

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def confirm(self, name):
        self.asked.append(name)
        return self.answer

    def decrypt(self, key_file=None, pasted="", elgamal_path=None, enc_path=None, out=""):
        return exchange_core.decrypt_received(
            self.private_file if key_file is None else key_file, pasted,
            elgamal_path or self.elgamal_file, enc_path or self.enc_file, out,
            CA, self.results, self.confirm)

    def encrypt(self, recipient="bob", username="me.user", key_path=None, src=None):
        return exchange_core.encrypt_file(
            recipient, username, self.aes_file if key_path is None else key_path,
            self.src_file if src is None else src, self.results, self.confirm)

    def result_files(self):
        return sorted(os.listdir(self.results)) if os.path.isdir(self.results) else []

    def read_result(self, name):
        with open(os.path.join(self.results, name), "rb") as f:
            return f.read()

    def assert_fails(self, call, *fragments, error=ClientError):
        with self.assertRaises(error) as ctx:
            call()
        message = str(ctx.exception)
        for fragment in fragments:
            self.assertIn(fragment, message)
        self.assertEqual(self.result_files(), [])           # nothing was written
        for secret in self.secret_strings():
            self.assertNotIn(secret, message)                # R80
        return message

    def secret_strings(self):
        return [str(self.a), self.text, base64.b64encode(self.key).decode()]


class PartA2Tests(Base):
    def test_encrypts_with_the_saved_key_and_names_the_output(self):
        out = self.encrypt()
        self.assertEqual(os.path.basename(out), "bob_me.user_report.txt.enc")
        blob = self.read_result("bob_me.user_report.txt.enc")
        self.assertEqual(len(blob), len(PLAINTEXT) + 28)
        self.assertEqual(file_crypto.decrypt_file_bytes(self.key, blob), PLAINTEXT)
        with open(self.src_file, "rb") as f:
            self.assertEqual(f.read(), PLAINTEXT)               # original untouched

    def test_two_runs_use_different_nonces(self):
        self.encrypt()
        first = self.read_result("bob_me.user_report.txt.enc")
        self.encrypt()
        second = self.read_result("bob_me.user_report.txt.enc")
        self.assertNotEqual(first[:12], second[:12])

    def test_key_file_with_trailing_line_ending_is_accepted(self):
        for ending in (b"\r\n", b"\n"):
            path = self.write("k.txt", self.text.encode() + ending)
            self.assertEqual(exchange_core.read_aes_key_file(path), self.key)

    def test_existing_output_kept_when_declined_and_replaced_when_agreed(self):
        self.encrypt()
        out = os.path.join(self.results, "bob_me.user_report.txt.enc")
        with open(out, "wb") as f:
            f.write(b"OLD")
        self.answer = False
        self.assertIsNone(self.encrypt())
        self.assertEqual(self.read_result("bob_me.user_report.txt.enc"), b"OLD")
        self.answer = True
        self.assertEqual(self.encrypt(), out)
        self.assertNotEqual(self.read_result("bob_me.user_report.txt.enc"), b"OLD")
        self.assertEqual(self.asked, ["bob_me.user_report.txt.enc"] * 2)

    def test_malformed_or_missing_key_file(self):
        for name, content in (("empty", b""), ("text", b"not a key"),
                              ("no padding", b"A" * 44), ("short", self.text.encode()[:40]),
                              ("non ascii", b"\xff" * 44)):
            with self.subTest(name):
                path = self.write("bad_key.txt", content)
                self.assert_fails(lambda: self.encrypt(key_path=path), "AES key file")
        self.assert_fails(lambda: self.encrypt(key_path=os.path.join(self.dir, "nope")),
                          "cannot read")
        self.assert_fails(lambda: self.encrypt(key_path=""), "no AES key file chosen")

    def test_invalid_recipient_or_username(self):
        for recipient, username in (("bad.name", "me"), ("../x", "me"), ("", "me"),
                                    ("bob", "bad name"), ("bob", ""), ("bob", "../x")):
            with self.subTest((recipient, username)):
                self.assert_fails(lambda: self.encrypt(recipient, username),
                                  error=ValidationError)

    def test_missing_source_file(self):
        self.assert_fails(lambda: self.encrypt(src=os.path.join(self.dir, "gone.txt")),
                          "cannot read")
        self.assert_fails(lambda: self.encrypt(src=""), "no file to encrypt chosen")

    def test_file_over_the_size_cap_is_refused(self):
        with mock.patch.object(file_crypto, "MAX_FILE_BYTES", 10):
            self.assert_fails(lambda: self.encrypt(), "too large")

    def test_empty_file_is_encrypted(self):
        empty = self.write("empty.txt", b"")
        self.encrypt(src=empty)
        self.assertEqual(len(self.read_result("bob_me.user_empty.txt.enc")), 28)


class EndToEndTests(Base):
    def test_original_file_comes_back_byte_for_byte_from_a_key_file(self):
        out = self.decrypt()
        self.assertEqual(os.path.basename(out), "report.bin.enc.decrypted")
        self.assertEqual(self.read_result("report.bin.enc.decrypted"), PLAINTEXT)

    def test_original_file_comes_back_from_a_pasted_key(self):
        self.decrypt(key_file="", pasted=f"  {self.a}\n")
        self.assertEqual(self.read_result("report.bin.enc.decrypted"), PLAINTEXT)

    def test_key_file_wins_when_both_are_given(self):
        self.decrypt(key_file=self.private_file, pasted=str(self.a + 1))
        self.assertEqual(self.read_result("report.bin.enc.decrypted"), PLAINTEXT)
        os.remove(os.path.join(self.results, "report.bin.enc.decrypted"))
        wrong = self.write("wrong.txt", str(self.a + 1).encode())
        self.assert_fails(lambda: self.decrypt(key_file=wrong, pasted=str(self.a)))

    def test_part_a2_output_decrypts_with_part_b(self):
        # encrypt a file with the saved key (A2), then decrypt it with the private key (B)
        self.encrypt()
        enc = os.path.join(self.results, "bob_me.user_report.txt.enc")
        self.decrypt(enc_path=enc, out="back.txt")
        self.assertEqual(self.read_result("back.txt"), PLAINTEXT)

    def test_custom_output_name(self):
        self.decrypt(out="my_copy.bin")
        self.assertEqual(self.result_files(), ["my_copy.bin"])

    def test_existing_output_kept_when_declined_and_replaced_when_agreed(self):
        self.decrypt()
        path =os.path.join(self.results, "report.bin.enc.decrypted")
        with open(path, "wb") as f:
            f.write(b"OLD")
        self.answer = False
        self.assertIsNone(self.decrypt())
        self.assertEqual(self.read_result("report.bin.enc.decrypted"), b"OLD")
        self.answer = True
        self.decrypt()
        self.assertEqual(self.read_result("report.bin.enc.decrypted"), PLAINTEXT)

    def test_functions_directly(self):
        lines = elgamal_decrypt.parse_key_file(self.key_blob)
        text = elgamal_decrypt.decrypt_lines(lines, self.a, CA.p)
        self.assertEqual(text, self.text)
        key = elgamal_decrypt.recover_aes_key(text)
        self.assertEqual(file_crypto.decrypt_file_bytes(key, self.enc_blob), PLAINTEXT)

    def test_helpers_use_the_shared_function(self):
        self.assertIs(helpers.decrypt_lines, elgamal_decrypt.decrypt_lines)


class KeyFileLineEndingTests(Base):
    def test_all_variants_give_the_same_key(self):
        plain = [ln.encode() for ln in self.lines]
        variants = {
            "crlf": b"\r\n".join(plain) + b"\r\n",
            "lf": b"\n".join(plain) + b"\n",
            "cr": b"\r".join(plain) + b"\r",
            "mixed": plain[0] + b"\r\n" + b"\n".join(plain[1:5]) + b"\r" + b"\r\n".join(plain[5:]),
            "no final newline": b"\r\n".join(plain),
            "bom": b"\xef\xbb\xbf" + b"\r\n".join(plain) + b"\r\n",
            "trailing blank lines": b"\n".join(plain) + b"\n\n\n",
            "spaces": b"\n".join(b"  " + ln + b" \t" for ln in plain) + b"\n",
        }
        for name, blob in variants.items():
            with self.subTest(name):
                self.assertEqual(elgamal_decrypt.parse_key_file(blob), self.lines)
                path = self.write("variant.txt", blob)
                self.decrypt(elgamal_path=path)
                self.assertEqual(self.read_result("report.bin.enc.decrypted"), PLAINTEXT)
                os.remove(os.path.join(self.results, "report.bin.enc.decrypted"))


class PartBFailureTests(Base):
    def lines_file(self, lines):
        return self.write("k.txt", b"".join(ln.encode() + b"\r\n" for ln in lines))

    def test_wrong_line_count(self):
        for n in (10, 12):
            with self.subTest(lines=n):
                path = self.lines_file((self.lines + self.lines)[:n])
                self.assert_fails(lambda: self.decrypt(elgamal_path=path),
                                  "exactly 11 lines", f"found {n}")

    def test_empty_line_between_data_lines(self):
        # 11 physical lines, one of them empty and in the middle
        lines = [ln.encode() for ln in self.lines[:5]] + [b""] + [ln.encode() for ln in self.lines[5:10]]
        path = self.write("k.txt", b"\r\n".join(lines) + b"\r\n")
        self.assert_fails(lambda: self.decrypt(elgamal_path=path), "line 6 is empty")

    def test_bad_base64(self):
        lines = list(self.lines)
        lines[3] = "!!!notbase64!"[:12]
        self.assert_fails(lambda: self.decrypt(elgamal_path=self.lines_file(lines)),
                          "line 4 is not valid Base64")

    def test_line_with_wrong_decoded_length(self):
        lines = list(self.lines)
        lines[0] = base64.b64encode(b"123456789012").decode()
        self.assert_fails(lambda: self.decrypt(elgamal_path=self.lines_file(lines)),
                          "line 1 must decode to 8 bytes")

    def test_recovered_text_with_wrong_length_or_not_base64(self):
        with self.assertRaises(DecryptionError) as ctx:
            elgamal_decrypt.recover_aes_key("A" * 44)         # decodes to 33 bytes
        self.assertIn("wrong length", str(ctx.exception))
        with self.assertRaises(DecryptionError):
            elgamal_decrypt.recover_aes_key("!" * 44)

    def test_end_to_end_wrong_key_length(self):
        # an El Gamal key file that encrypts a 44-char text decoding to 33 bytes
        lines = elgamal.encrypt_text("A" * 44, CA.alpha, self.beta, CA.p)
        self.assert_fails(lambda: self.decrypt(elgamal_path=self.lines_file(lines)),
                          "wrong length", "33 bytes")

    def test_tampered_encrypted_file_fails_gcm(self):
        for position in (0, 20, len(self.enc_blob) - 1):       # nonce, ciphertext, tag
            with self.subTest(position):
                bad = bytearray(self.enc_blob)
                bad[position] ^= 0x01
                self.assert_fails(lambda: self.decrypt(enc_path=self.write("t.enc", bytes(bad))),
                                  "authentication failed")

    def test_encrypted_file_too_short_or_too_large(self):
        self.assert_fails(lambda: self.decrypt(enc_path=self.write("s.enc", b"\x00" * 20)),
                          "too short")
        with mock.patch.object(file_crypto, "MAX_FILE_BYTES", 10):
            self.assert_fails(lambda: self.decrypt(), "too large")

    def test_no_private_key_given(self):
        self.assert_fails(lambda: self.decrypt(key_file="", pasted=""), "no private key given")
        self.assert_fails(lambda: self.decrypt(key_file="  ", pasted="  \n"),
                          "no private key given")

    def test_private_key_file_problems(self):
        for name, content in (("empty", b""), ("text", b"abc"), ("zero", b"0"),
                              ("too big", str(CA.p).encode()), ("negative", b"-5"),
                              ("two numbers", b"12 34")):
            with self.subTest(name):
                bad = self.write("bad_key.txt", content)
                self.assert_fails(lambda: self.decrypt(key_file=bad))
        self.assert_fails(lambda: self.decrypt(key_file=os.path.join(self.dir, "missing.txt")),
                          "cannot read the private key file")

    def test_pasted_private_key_problems(self):
        for pasted in ("abc", "0", str(CA.p), "-5", "12 34"):
            with self.subTest(pasted):
                self.assert_fails(lambda: self.decrypt(key_file="", pasted=pasted))

    def test_wrong_private_key(self):
        self.assert_fails(lambda: self.decrypt(key_file="", pasted=str(self.a + 1)))

    def test_unsafe_output_names(self):
        for name in ("..", "../x", "a/b", "a\\b", "C:x"):
            with self.subTest(name):
                self.assert_fails(lambda: self.decrypt(out=name), "plain file name")

    def test_missing_input_files(self):
        gone = os.path.join(self.dir, "gone")
        self.assert_fails(lambda: self.decrypt(elgamal_path=gone), "cannot read")
        self.assert_fails(lambda: self.decrypt(enc_path=gone), "cannot read")

    def test_p_comes_from_the_ca_file_not_from_the_code(self):
        # the module sources must not contain p
        for module in ("exchange_core.py", "elgamal_decrypt.py", "exchange_gui.py"):
            with open(os.path.join(helpers.APP_DIR, module), encoding="utf-8") as f:
                self.assertNotIn(str(CA.p), f.read(), module)


class NoLeakageTests(Base):
    def test_error_messages_never_contain_secrets(self):
        bad = bytearray(self.enc_blob)
        bad[15] ^= 1
        wrong = self.write("wrong.txt", str(self.a + 1).encode())
        calls = [
            lambda: self.decrypt(enc_path=self.write("t.enc", bytes(bad))),
            lambda: self.decrypt(elgamal_path=self.write("s.txt", self.key_blob[:30])),
            lambda: self.decrypt(key_file="", pasted=""),
            lambda: self.decrypt(key_file=wrong),
            lambda: self.decrypt(key_file=self.private_file + "x"),
            lambda: self.decrypt(key_file="", pasted=str(self.a) + "x"),
            lambda: self.encrypt(key_path=self.write("bad.txt", self.text.encode()[:40])),
        ]
        for call in calls:
            try:
                call()
                self.fail("expected an error")
            except ClientError as exc:
                for secret in self.secret_strings():
                    self.assertNotIn(secret, str(exc))


class RealKeyTests(unittest.TestCase):
    """Needs MY real private key and certificate (same skip rules as requirement 52)."""

    def test_self_round_trip_through_part_a2_and_b(self):
        a = helpers.load_private_key()
        if a is None:
            self.skipTest("CRYPTO_PRIVATE_KEY_FILE is not set: skipping the real-key test")
        cert_path = os.environ.get("CRYPTO_MY_CERT_FILE")
        if not cert_path or not os.path.exists(cert_path):
            self.skipTest("CRYPTO_MY_CERT_FILE (path of my certificate) is not set: skipping")
        with open(cert_path, "rb") as f:
            cert_bytes = f.read()
        verified = verify_certificate(cert_bytes, CA, check_format(cert_bytes).username)
        if pow(CA.alpha, a, CA.p) != verified.beta:
            self.skipTest("private key does not match my certificate")
        with tempfile.TemporaryDirectory() as tmp:
            results = os.path.join(tmp, "results")
            key = aes_key.new_aes_key()
            text = aes_key.to_base64_text(key)
            blob = elgamal.join_lines(elgamal.encrypt_text(text, CA.alpha, verified.beta, CA.p))
            key_path = os.path.join(tmp, "aes_key_for_me.txt")
            elgamal_path = os.path.join(tmp, "key.elgamal.txt")
            src = os.path.join(tmp, "doc.txt")
            for path, data in ((key_path, text.encode()), (elgamal_path, blob), (src, PLAINTEXT)):
                with open(path, "wb") as f:
                    f.write(data)
            enc = exchange_core.encrypt_file("me", "me.user", key_path, src, results,
                                             lambda n: True)
            out = exchange_core.decrypt_received(
                os.environ["CRYPTO_PRIVATE_KEY_FILE"], "", elgamal_path, enc, "doc.out",
                CA, results, lambda n: True)
            with open(out, "rb") as f:
                self.assertEqual(f.read(), PLAINTEXT)


if __name__ == "__main__":
    unittest.main()
