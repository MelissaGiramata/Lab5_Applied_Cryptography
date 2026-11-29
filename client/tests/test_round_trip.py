"""Self round trip (needs CRYPTO_PRIVATE_KEY_FILE) and a headless GUI flow test."""

import os
import tempfile
import tkinter as tk
import unittest
from unittest import mock

import helpers
from ca_info import load_ca_info
from certificate import check_format, verify_certificate
from fake_server import FakeServer, frame
import gui
import results_store

CA = load_ca_info(helpers.CA_FILE)
with open(helpers.TEST_CERT_FILE, "rb") as _f:
    CERT = _f.read()


class SelfRoundTripTests(unittest.TestCase):
    """Encrypt to MY OWN verified certificate, decrypt with my private key."""

    def test_self_round_trip(self):
        a = helpers.load_private_key()
        if a is None:
            self.skipTest("CRYPTO_PRIVATE_KEY_FILE is not set: skipping the self round-trip test")
        cert_path = os.environ.get("CRYPTO_MY_CERT_FILE")
        if not cert_path or not os.path.exists(cert_path):
            self.skipTest("CRYPTO_MY_CERT_FILE (path of my certificate) is not set: skipping")
        with open(cert_path, "rb") as f:
            cert_bytes = f.read()
        parsed = check_format(cert_bytes)
        verified = verify_certificate(cert_bytes, CA, parsed.username)
        if pow(CA.alpha, a, CA.p) != verified.beta:
            self.skipTest("private key does not match my certificate")
        text, blob = gui.make_encrypted_key(verified, CA)
        lines = blob.decode("ascii").split("\r\n")[:-1]
        self.assertEqual(helpers.decrypt_lines(lines, a, CA.p), text)
        self.assertEqual(len(text), 44)


class KeyMismatchSkipLogicTests(unittest.TestCase):
    def test_wrong_private_key_is_detected(self):
        verified = verify_certificate(CERT, CA, "mperkin2")
        self.assertNotEqual(pow(CA.alpha, 12345, CA.p), verified.beta)


class DialogStub:
    """Replaces tkinter.messagebox in the GUI tests: no real dialog can ever open.
    askyesno records the prompt and returns self.answer. Any other dialog function
    fails the test loudly instead of opening a window."""

    def __init__(self):
        self.answer = True
        self.prompts = []

    def askyesno(self, title=None, message=None, **kwargs):
        self.prompts.append((title, message))
        return self.answer

    def __getattr__(self, name):
        if name.startswith(("show", "ask")):
            raise AssertionError(f"unexpected dialog messagebox.{name} in a test")
        raise AttributeError(name)


def _tk_root():
    try:
        root = tk.Tk()
    except tk.TclError:
        return None
    root.withdraw()
    return root


class GuiFlowTests(unittest.TestCase):
    """Drive the real window against the fake server with the section 13.5 certificate."""

    def setUp(self):
        self.root = _tk_root()
        if self.root is None:
            self.skipTest("no display available for tkinter")
        self.addCleanup(self.root.destroy)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = os.path.join(self._tmp.name, "results")
        self.dialogs = DialogStub()
        patcher = mock.patch.object(gui, "messagebox", self.dialogs)
        patcher.start()
        self.addCleanup(patcher.stop)

    def read(self, name):
        with open(os.path.join(self.dir, name), "rb") as f:
            return f.read()

    def pump(self, until, seconds=5):
        import time
        end = time.time() + seconds
        while time.time() < end:
            self.root.update()
            if until():
                return True
            time.sleep(0.01)
        return False

    def make_app(self, server):
        app = gui.App(self.root, CA, results_dir=self.dir, timeout=3)
        self.addCleanup(app.close)
        app.host.set("127.0.0.1")
        app.port.set(str(server.port))
        app.username.set("me.user")
        app.recipient.set("mperkin2")
        return app

    def enabled(self, button):
        return str(button.cget("state")) == "normal"

    def test_initial_state_encrypt_disabled(self):
        with FakeServer(lambda h: None) as s:
            app = self.make_app(s)
            self.assertFalse(self.enabled(app.encrypt_button))
            self.assertEqual(app.port.get(), str(s.port))

    def test_full_flow(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
            app = self.make_app(s)
            app.on_fetch()
            self.assertTrue(self.pump(lambda: app.verified is not None))
            self.assertTrue(self.enabled(app.encrypt_button))
            self.assertIn("verified successfully", app.status.get())
            with open(os.path.join(self.dir, "mperkin2.cert"), "rb") as f:
                self.assertEqual(f.read(), CERT)
            req = s.requests[0]
            self.assertEqual((req["username"], req["cert_username"]), ("me.user", "mperkin2"))

            app.on_encrypt()
            self.assertIn("Success", app.status.get())
            with open(os.path.join(self.dir, "aes_key_for_mperkin2.txt"), "rb") as f:
                key_text = f.read()
            with open(os.path.join(self.dir, "aes_key_for_mperkin2.elgamal.txt"), "rb") as f:
                blob = f.read()
            self.assertEqual(len(key_text), 44)
            self.assertEqual(len(blob), 154)
            self.assertEqual(blob.count(b"\r\n"), 11)
            self.assertNotIn(key_text.decode(), app.status.get())     # key is never shown

    def test_edit_after_verification_disables_encrypt(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
            app = self.make_app(s)
            for var, value in ((app.host, "127.0.0.2"), (app.port, "9"),
                               (app.username, "other"), (app.recipient, "someone")):
                app.on_fetch()
                self.assertTrue(self.pump(lambda: app.verified is not None))
                self.assertTrue(self.enabled(app.encrypt_button))
                old = var.get()
                var.set(value)
                self.assertIsNone(app.verified, f"edit to {value!r} should discard verification")
                self.assertFalse(self.enabled(app.encrypt_button))
                var.set(old)
                self.assertFalse(self.enabled(app.encrypt_button))   # still needs a new fetch

    def test_edit_during_fetch_discards_result(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT), delay=0.5) as s:
            app = self.make_app(s)
            app.on_fetch()
            app.username.set("changed.user")
            self.assertTrue(self.pump(lambda: not app.fetching))
            self.assertIsNone(app.verified)
            self.assertFalse(self.enabled(app.encrypt_button))
            self.assertFalse(os.path.exists(self.dir) and os.listdir(self.dir))

    def test_no_certificate_shown_cleanly(self):
        with FakeServer(lambda h: frame({"type": "error",
                                         "detail": "no certificate for that user"})) as s:
            app = self.make_app(s)
            app.on_fetch()
            self.assertTrue(self.pump(lambda: not app.fetching))
            self.assertEqual(app.status.get(), "Error: no certificate for that user")
            self.assertFalse(self.enabled(app.encrypt_button))

    def test_wrong_certificate_rejected_and_not_saved(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
            app = self.make_app(s)
            app.recipient.set("someoneelse")           # server hands back mperkin2's cert
            app.on_fetch()
            self.assertTrue(self.pump(lambda: not app.fetching))
            self.assertIn("username check failed", app.status.get())
            self.assertFalse(self.enabled(app.encrypt_button))
            self.assertFalse(os.path.exists(self.dir) and os.listdir(self.dir))

    def test_tampered_certificate_rejected_and_not_saved(self):
        bad = bytearray(CERT)
        bad[len(b"prime number basis = 4294")] ^= 0x01
        with FakeServer(lambda h: frame({"type": "certificate_result"}, bytes(bad))) as s:
            app = self.make_app(s)
            app.on_fetch()
            self.assertTrue(self.pump(lambda: not app.fetching))
            self.assertFalse(self.enabled(app.encrypt_button))
            self.assertFalse(os.path.exists(self.dir) and os.listdir(self.dir))

    def test_invalid_inputs_do_not_start_a_fetch(self):
        with FakeServer(lambda h: None) as s:
            app = self.make_app(s)
            app.recipient.set("first.last")
            app.on_fetch()
            self.assertFalse(app.fetching)
            self.assertIn("no dots", app.status.get())
            self.assertEqual(s.requests, [])

    def verified_app(self, server):
        app = self.make_app(server)
        app.on_fetch()
        self.assertTrue(self.pump(lambda: app.verified is not None))
        self.dialogs.prompts.clear()
        return app

    def test_overwrite_yes_replaces_both_files(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
            app = self.verified_app(s)
            results_store.save_key_pair("mperkin2", "o" * 44, b"old", self.dir)
            self.dialogs.answer = True
            app.on_encrypt()
            self.assertEqual(len(self.dialogs.prompts), 1)
            prompt = self.dialogs.prompts[0][1]
            self.assertIn("aes_key_for_mperkin2.txt", prompt)
            self.assertIn("aes_key_for_mperkin2.elgamal.txt", prompt)
            self.assertIn("Success", app.status.get())
            self.assertEqual(len(self.read("aes_key_for_mperkin2.txt")), 44)
            self.assertNotEqual(self.read("aes_key_for_mperkin2.txt"), b"o" * 44)
            self.assertEqual(len(self.read("aes_key_for_mperkin2.elgamal.txt")), 154)

    def test_overwrite_no_writes_neither_file(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
            app = self.verified_app(s)
            results_store.save_key_pair("mperkin2", "o" * 44, b"old", self.dir)
            self.dialogs.answer = False
            app.on_encrypt()
            self.assertEqual(len(self.dialogs.prompts), 1)
            self.assertIn("nothing was written", app.status.get())
            self.assertEqual(self.read("aes_key_for_mperkin2.txt"), b"o" * 44)
            self.assertEqual(self.read("aes_key_for_mperkin2.elgamal.txt"), b"old")

    def test_overwrite_no_when_only_one_file_exists_creates_no_other(self):
        """Pair rule: declining for one existing file means the missing one is not written either."""
        for existing, missing in (("aes_key_for_mperkin2.txt", "aes_key_for_mperkin2.elgamal.txt"),
                                  ("aes_key_for_mperkin2.elgamal.txt", "aes_key_for_mperkin2.txt")):
            with self.subTest(existing=existing):
                with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
                    app = self.verified_app(s)
                    with open(os.path.join(self.dir, existing), "wb") as f:
                        f.write(b"keep me")
                    self.dialogs.answer = False
                    app.on_encrypt()
                    self.assertEqual(len(self.dialogs.prompts), 1)
                    self.assertEqual(self.read(existing), b"keep me")
                    self.assertFalse(os.path.exists(os.path.join(self.dir, missing)))
                    os.remove(os.path.join(self.dir, existing))

    def test_no_prompt_when_no_key_files_exist(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
            app = self.verified_app(s)
            app.on_encrypt()
            self.assertEqual(self.dialogs.prompts, [])
            self.assertIn("Success", app.status.get())

    def test_existing_certificate_yes_overwrites_and_no_keeps(self):
        with FakeServer(lambda h: frame({"type": "certificate_result"}, CERT)) as s:
            app = self.make_app(s)
            os.makedirs(self.dir)
            cert_path = os.path.join(self.dir, "mperkin2.cert")
            with open(cert_path, "wb") as f:
                f.write(b"old cert")
            self.dialogs.answer = False
            app.on_fetch()
            self.assertTrue(self.pump(lambda: not app.fetching))
            self.assertEqual(len(self.dialogs.prompts), 1)
            self.assertEqual(self.read("mperkin2.cert"), b"old cert")
            self.assertIn("kept", app.status.get())
            self.dialogs.answer = True
            app.on_fetch()
            self.assertTrue(self.pump(lambda: not app.fetching))
            self.assertEqual(self.read("mperkin2.cert"), CERT)

    def test_stub_blocks_unexpected_dialogs(self):
        with self.assertRaises(AssertionError):
            gui.messagebox.showerror("x", "y")

if __name__ == "__main__":
    unittest.main()
