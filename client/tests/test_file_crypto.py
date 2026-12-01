"""AES-256-GCM file encryption (spec section 5): R66, R84, R85, R83."""

import unittest

import helpers  # noqa: F401  (sets sys.path)
import file_crypto
from errors import DecryptionError, EncryptionError

KEY = bytes(range(32))
SPEC_NONCE = bytes(range(12))
SPEC_FILE = bytes.fromhex(
    "000102030405060708090a0b2f67ba77aac5b574ff2df305301c56437e2377b98ef3961c271928")


class SpecVectorTests(unittest.TestCase):
    def test_spec_section_9_vector_encrypts_exactly(self):
        out = file_crypto._encrypt_with_nonce(KEY, SPEC_NONCE, b"hello world")
        self.assertEqual(len(out), 39)
        self.assertEqual(out, SPEC_FILE)

    def test_spec_section_9_vector_decrypts(self):
        self.assertEqual(file_crypto.decrypt_file_bytes(KEY, SPEC_FILE), b"hello world")


class EncryptDecryptTests(unittest.TestCase):
    def test_length_is_plaintext_plus_28(self):
        for n in (0, 1, 15, 16, 17, 1000):
            self.assertEqual(len(file_crypto.encrypt_file_bytes(KEY, b"x" * n)), n + 28)

    def test_nonce_differs_between_runs(self):
        a = file_crypto.encrypt_file_bytes(KEY, b"same file")
        b = file_crypto.encrypt_file_bytes(KEY, b"same file")
        self.assertNotEqual(a[:12], b[:12])
        self.assertNotEqual(a, b)

    def test_round_trip_returns_original_bytes(self):
        data = bytes(range(256)) * 5 + b"\r\n\x00end"
        self.assertEqual(
            file_crypto.decrypt_file_bytes(KEY, file_crypto.encrypt_file_bytes(KEY, data)), data)

    def test_empty_file_round_trips(self):
        blob = file_crypto.encrypt_file_bytes(KEY, b"")
        self.assertEqual(len(blob), 28)
        self.assertEqual(file_crypto.decrypt_file_bytes(KEY, blob), b"")

    def test_changing_any_single_byte_fails(self):
        blob = file_crypto.encrypt_file_bytes(KEY, b"important data")
        for i in range(len(blob)):                 # nonce, ciphertext and tag bytes
            bad = bytearray(blob)
            bad[i] ^= 0x01
            with self.assertRaises(DecryptionError, msg=f"byte {i}"):
                file_crypto.decrypt_file_bytes(KEY, bytes(bad))

    def test_wrong_key_fails_with_authentication_message(self):
        blob = file_crypto.encrypt_file_bytes(KEY, b"data")
        with self.assertRaises(DecryptionError) as ctx:
            file_crypto.decrypt_file_bytes(bytes(32), blob)
        self.assertIn("authentication failed", str(ctx.exception))

    def test_file_shorter_than_28_bytes_is_rejected(self):
        for n in (0, 12, 27):
            with self.assertRaises(DecryptionError) as ctx:
                file_crypto.decrypt_file_bytes(KEY, b"\x00" * n)
            self.assertIn("too short", str(ctx.exception))

    def test_key_must_be_32_bytes(self):
        with self.assertRaises(EncryptionError):
            file_crypto.encrypt_file_bytes(b"short", b"x")
        with self.assertRaises(DecryptionError):
            file_crypto.decrypt_file_bytes(b"short", b"\x00" * 40)


if __name__ == "__main__":
    unittest.main()
