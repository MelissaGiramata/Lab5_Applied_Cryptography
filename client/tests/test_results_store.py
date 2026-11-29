import os
import tempfile
import unittest
from unittest import mock

import helpers
import results_store as rs
from errors import StoreError


class StoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = os.path.join(self._tmp.name, "results")     # does not exist yet

    def read(self, name):
        with open(os.path.join(self.dir, name), "rb") as f:
            return f.read()

    def test_certificate_saved_byte_for_byte(self):
        with open(helpers.TEST_CERT_FILE, "rb") as f:
            cert = f.read()
        rs.save_certificate("mperkin2", cert, self.dir)
        self.assertEqual(self.read("mperkin2.cert"), cert)

    def test_key_pair_written_in_binary_with_crlf(self):
        rs.save_key_pair("bob", "A" * 43 + "=", b"line\r\n" * 11, self.dir)
        self.assertEqual(self.read("aes_key_for_bob.txt"), b"A" * 43 + b"=")
        self.assertEqual(self.read("aes_key_for_bob.elgamal.txt"), b"line\r\n" * 11)
        self.assertEqual(sorted(os.listdir(self.dir)),
                         ["aes_key_for_bob.elgamal.txt", "aes_key_for_bob.txt"])

    def test_existing_targets(self):
        os.makedirs(self.dir)
        self.assertEqual(rs.existing_targets("bob", self.dir), [])
        rs.save_key_pair("bob", "x" * 44, b"y", self.dir)
        found = rs.existing_targets("bob", self.dir, which=("aes", "elgamal"))
        self.assertEqual(len(found), 2)
        self.assertEqual(rs.existing_targets("bob", self.dir, which=("cert",)), [])

    def test_overwrite_replaces_both(self):
        rs.save_key_pair("bob", "old" * 14 + "xx", b"old", self.dir)
        rs.save_key_pair("bob", "new" * 14 + "xx", b"new", self.dir)
        self.assertEqual(self.read("aes_key_for_bob.elgamal.txt"), b"new")
        self.assertTrue(self.read("aes_key_for_bob.txt").startswith(b"new"))
        self.assertEqual(len(os.listdir(self.dir)), 2)

    def test_failure_leaves_nothing_behind_when_fresh(self):
        real = os.replace
        calls = {"n": 0}

        def flaky(src, dst):
            calls["n"] += 1
            if calls["n"] == 2:                 # second move into place fails
                raise OSError("disk full")
            return real(src, dst)

        with mock.patch("results_store.os.replace", flaky):
            with self.assertRaises(StoreError):
                rs.save_key_pair("bob", "x" * 44, b"y", self.dir)
        self.assertEqual(os.listdir(self.dir), [])

    def test_failure_restores_old_files(self):
        rs.save_key_pair("bob", "old" * 14 + "xx", b"old", self.dir)
        real = os.replace
        seen = {"tmp_moves": 0}

        def flaky(src, dst):
            if src.endswith(".tmp"):
                seen["tmp_moves"] += 1
                if seen["tmp_moves"] == 2:
                    raise OSError("disk full")
            return real(src, dst)

        with mock.patch("results_store.os.replace", flaky):
            with self.assertRaises(StoreError):
                rs.save_key_pair("bob", "new" * 14 + "xx", b"new", self.dir)
        self.assertEqual(self.read("aes_key_for_bob.elgamal.txt"), b"old")
        self.assertTrue(self.read("aes_key_for_bob.txt").startswith(b"old"))
        self.assertEqual(len(os.listdir(self.dir)), 2)

    def test_temp_write_failure_writes_nothing(self):
        real_open = open

        def bad_open(path, mode="r", *a, **k):
            if ".elgamal.txt." in str(path):
                raise OSError("denied")
            return real_open(path, mode, *a, **k)

        with mock.patch("results_store.open", bad_open, create=True):
            with self.assertRaises(StoreError):
                rs.save_key_pair("bob", "x" * 44, b"y", self.dir)
        self.assertEqual(os.listdir(self.dir), [])

    def test_bad_recipient_rejected(self):
        for bad in ("..", "a/b", "a\\b", "x.y"):
            with self.assertRaises(StoreError):
                rs.save_certificate(bad, b"x", self.dir)
            with self.assertRaises(StoreError):
                rs.existing_targets(bad, self.dir)


if __name__ == "__main__":
    unittest.main()
