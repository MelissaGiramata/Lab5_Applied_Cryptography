import base64
import unittest

import helpers
from aes_key import group_to_int, new_aes_key, split_groups, to_base64_text
from errors import ValidationError
from validation import check_my_username, check_port, check_recipient


class AesKeyTests(unittest.TestCase):
    def test_key_is_32_random_bytes(self):
        k1, k2 = new_aes_key(), new_aes_key()
        self.assertEqual(len(k1), 32)
        self.assertNotEqual(k1, k2)

    def test_base64_text_is_44_chars_ending_in_one_equals(self):
        for _ in range(50):
            t = to_base64_text(new_aes_key())
            self.assertEqual(len(t), 44)
            self.assertTrue(t.endswith("=") and not t.endswith("=="))
            self.assertNotIn("-", t)
            self.assertNotIn("_", t)

    def test_standard_not_urlsafe(self):
        key = bytes([0xFB, 0xFF] * 16)          # would give '-' / '_' in URL-safe Base64
        text = to_base64_text(key)
        self.assertEqual(text, base64.b64encode(key).decode())
        self.assertIn("+", text)
        self.assertIn("/", text)

    def test_wrong_key_length(self):
        with self.assertRaises(ValueError):
            to_base64_text(b"short")

    def test_split_groups(self):
        t = to_base64_text(bytes(range(32)))
        g = split_groups(t)
        self.assertEqual(len(g), 11)
        self.assertTrue(all(len(x) == 4 for x in g))
        self.assertEqual("".join(g), t)

    def test_group_to_int_example(self):
        self.assertEqual(group_to_int("/Fz7"), 0x2F467A37)
        self.assertEqual(group_to_int("/Fz7"), 793147959)
        self.assertEqual(group_to_int("zzzz"), 2054847098)


class ValidationTests(unittest.TestCase):
    def test_port(self):
        self.assertEqual(check_port("8080"), 8080)
        self.assertEqual(check_port(" 1 "), 1)
        self.assertEqual(check_port("65535"), 65535)
        for bad in ("", "0", "65536", "-1", "80a", "8.0", "٣"):
            with self.assertRaises(ValidationError):
                check_port(bad)

    def test_my_username_allows_dots(self):
        self.assertEqual(check_my_username("first.last-1_X"), "first.last-1_X")
        self.assertEqual(check_my_username("a" * 32), "a" * 32)
        for bad in ("", "a" * 33, "bad name", "a/b", "é", "a\n"):
            with self.assertRaises(ValidationError):
                check_my_username(bad)

    def test_recipient_forbids_dots(self):
        self.assertEqual(check_recipient("mperkin2"), "mperkin2")
        self.assertEqual(check_recipient("a_b-C9"), "a_b-C9")
        for bad in ("", "a" * 33, "first.last", "a b", "..", "a\n", "é"):
            with self.assertRaises(ValidationError):
                check_recipient(bad)


if __name__ == "__main__":
    unittest.main()
