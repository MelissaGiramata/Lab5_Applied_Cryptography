import base64
import unittest

import helpers
from elgamal import (_encrypt_with_b, _pack_line, encrypt_line, encrypt_text, join_lines,
                     random_b)
from errors import EncryptionError

P, ALPHA = 4294967291, 1000005
BETA = 1034503561
# a toy private key: beta = alpha^a mod p
A = 123456789
BETA_A = pow(ALPHA, A, P)
KEY_TEXT = "/Fz7" + "AbCd" * 10          # 44 chars


class ToyExampleTests(unittest.TestCase):
    def test_hand_checked_encryption(self):
        sigma, y2 = _encrypt_with_b(10, 5, 8, 23, 3)
        self.assertEqual((sigma, y2), (10, 14))

    def test_hand_checked_decryption(self):
        # a = 6, p = 23: delta = 10^6 mod 23 = 6 ; 6^-1 = 4 ; x = 4*14 mod 23 = 10
        p, a = 23, 6
        self.assertEqual(pow(5, a, p), 8)              # beta
        delta = pow(10, a, p)
        x = (pow(delta, -1, p) * 14) % p
        self.assertEqual(x, 10)

    def test_group_value_example_from_requirements(self):
        self.assertEqual(int.from_bytes(b"/Fz7", "big"), 793147959)
        self.assertEqual(int.from_bytes(b"zzzz", "big"), 2054847098)


class RandomBTests(unittest.TestCase):
    def test_range_for_course_p(self):
        low, high = 429496729, 3865470566       # floor(0.1p), ceil(0.9p)
        for _ in range(2000):
            b = random_b(P)
            self.assertTrue(low <= b <= high)

    def test_range_integer_arithmetic_small_p(self):
        # p = 23: floor(2.3) = 2, ceil(20.7) = 21
        seen = {random_b(23) for _ in range(3000)}
        self.assertEqual(min(seen), 2)
        self.assertEqual(max(seen), 21)

    def test_excludes_one_and_p_minus_one(self):
        for _ in range(500):
            self.assertNotIn(random_b(23), (1, 22))

    def test_values_vary(self):
        self.assertGreater(len({random_b(P) for _ in range(50)}), 40)


class OutputFormatTests(unittest.TestCase):
    def setUp(self):
        self.lines = encrypt_text(KEY_TEXT, ALPHA, BETA_A, P)
        self.blob = join_lines(self.lines)

    def test_eleven_lines_each_12_chars_8_bytes(self):
        self.assertEqual(len(self.lines), 11)
        for line in self.lines:
            self.assertEqual(len(line), 12)
            self.assertTrue(line.endswith("="))
            self.assertEqual(len(base64.b64decode(line, validate=True)), 8)

    def test_file_is_154_bytes_all_crlf(self):
        self.assertEqual(len(self.blob), 154)
        self.assertTrue(self.blob.endswith(b"\r\n"))
        self.assertEqual(self.blob.count(b"\r\n"), 11)
        self.assertEqual(self.blob.count(b"\n"), 11)
        self.assertEqual(self.blob.count(b"\r"), 11)
        parts = self.blob.split(b"\r\n")
        self.assertEqual(len(parts), 12)
        self.assertEqual(parts[-1], b"")
        self.assertTrue(all(len(x) == 12 for x in parts[:-1]))

    def test_byte_layout_sigma_then_y2_big_endian(self):
        sigma, y2 = 10, 14
        raw = base64.b64decode(_pack_line(sigma, y2))
        self.assertEqual(raw, bytes([0, 0, 0, 10, 0, 0, 0, 14]))

    def test_round_trip_with_known_private_key(self):
        self.assertEqual(helpers.decrypt_lines(self.lines, A, P), KEY_TEXT)

    def test_sigma_and_y2_fit_and_below_p(self):
        for line in self.lines:
            raw = base64.b64decode(line)
            self.assertLess(int.from_bytes(raw[:4], "big"), P)
            self.assertLess(int.from_bytes(raw[4:], "big"), P)

    def test_fresh_randomness_between_runs(self):
        again = join_lines(encrypt_text(KEY_TEXT, ALPHA, BETA_A, P))
        self.assertNotEqual(self.blob, again)

    def test_same_group_repeated_gives_different_lines(self):
        lines = encrypt_text("AAAA" * 11, ALPHA, BETA_A, P)
        self.assertEqual(len(set(lines)), 11)

    def test_wrong_length_rejected(self):
        with self.assertRaises(EncryptionError):
            encrypt_text("short", ALPHA, BETA_A, P)
        with self.assertRaises(EncryptionError):
            join_lines(self.lines[:10])

    def test_x_not_below_p_rejected(self):
        with self.assertRaises(EncryptionError):
            encrypt_line(P, ALPHA, BETA_A, P)


if __name__ == "__main__":
    unittest.main()
