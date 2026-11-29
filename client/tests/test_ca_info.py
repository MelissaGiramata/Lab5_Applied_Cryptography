import os
import tempfile
import unittest

import helpers
from ca_info import CAInfo, check_p_for_groups, load_ca_info
from errors import CAInfoError


class LoadCAInfoTests(unittest.TestCase):
    def test_real_file_parses(self):
        info = load_ca_info(helpers.CA_FILE)
        self.assertIsInstance(info, CAInfo)
        self.assertEqual(info.p, 4294967291)
        self.assertEqual(info.alpha, 1000005)
        self.assertTrue(info.public_key_pem.startswith(b"-----BEGIN PUBLIC KEY-----\n"))
        self.assertTrue(info.public_key_pem.endswith(b"-----END PUBLIC KEY-----\n"))

    def _load_text(self, text):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ca.txt")
            with open(path, "w", encoding="ascii") as f:
                f.write(text)
            return load_ca_info(path)

    def test_missing_p(self):
        with self.assertRaises(CAInfoError):
            self._load_text("alpha = 5\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")

    def test_missing_alpha(self):
        with self.assertRaises(CAInfoError):
            self._load_text("p = 5\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")

    def test_missing_pem(self):
        with self.assertRaises(CAInfoError):
            self._load_text("p = 5\nalpha = 3\n")

    def test_malformed_p(self):
        with self.assertRaises(CAInfoError):
            self._load_text("p = abc\nalpha = 3\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")

    def test_missing_file(self):
        with self.assertRaises(CAInfoError):
            load_ca_info(os.path.join(helpers.TESTS_DIR, "does_not_exist.txt"))


class PCheckTests(unittest.TestCase):
    def test_accepts_course_p(self):
        check_p_for_groups(4294967291)

    def test_rejects_too_small(self):
        for p in (23, 2054847098):
            with self.assertRaises(CAInfoError):
                check_p_for_groups(p)

    def test_rejects_too_large(self):
        for p in (2 ** 32, 2 ** 32 + 15):
            with self.assertRaises(CAInfoError):
                check_p_for_groups(p)

    def test_boundaries_just_inside(self):
        check_p_for_groups(2054847099)
        check_p_for_groups(2 ** 32 - 1)


if __name__ == "__main__":
    unittest.main()
