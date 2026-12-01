"""The exchange window with stubbed dialogs (R62-R81, R84, R87-R89). No real dialog can open."""

import base64
import os
import secrets
import tempfile
import unittest
from unittest import mock

import helpers
import aes_key
import elgamal
import exchange_gui
import file_crypto
from ca_info import load_ca_info
from test_round_trip import _tk_root

CA = load_ca_info(helpers.CA_FILE)
PLAINTEXT = b"window test file\r\n\x00\x01 binary \xfe\xff"


class MessageBoxStub:
    """Replaces tkinter.messagebox: records each yes/no prompt, returns self.answer.
    Any other dialog function fails the test instead of opening a window."""

    def __init__(self):
        self.answer = True
        self.prompts = []

    def askyesno(self, title=None, message=None, **kwargs):
        self.prompts.append((title, message))
        return self.answer

    def __getattr__(self, name):
        raise AssertionError(f"unexpected dialog messagebox.{name} in a test")


class FileDialogStub:
    """Replaces tkinter.filedialog: returns the next queued path ("" = cancelled)."""

    def __init__(self):
        self.queue = []
        self.titles = []

    def askopenfilename(self, **kwargs):
        self.titles.append(kwargs.get("title"))
        return self.queue.pop(0) if self.queue else ""

    def __getattr__(self, name):
        raise AssertionError(f"unexpected dialog filedialog.{name} in a test")


class ExchangeGuiTests(unittest.TestCase):
    def setUp(self):
        self.root = _tk_root()
        if self.root is None:
            self.skipTest("no display available for tkinter")
        self.addCleanup(self._destroy_root)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name
        self.results = os.path.join(self.dir, "results")
        self.boxes = MessageBoxStub()
        self.files = FileDialogStub()
        for name, stub in (("messagebox", self.boxes), ("filedialog", self.files)):
            patcher = mock.patch.object(exchange_gui, name, stub)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.a = 1000 + secrets.randbelow(CA.p - 2000)
        self.beta = pow(CA.alpha, self.a, CA.p)
        self.key = aes_key.new_aes_key()
        self.text = aes_key.to_base64_text(self.key)
        blob = elgamal.join_lines(elgamal.encrypt_text(self.text, CA.alpha, self.beta, CA.p))
        self.private_file = self.write("private.txt", f"{self.a}\n".encode())
        self.elgamal_file = self.write("key.elgamal.txt", blob)
        self.enc_file = self.write("report.bin.enc", file_crypto.encrypt_file_bytes(self.key, PLAINTEXT))
        self.src_file = self.write("report.txt", PLAINTEXT)
        os.makedirs(self.results)
        self.key_file = os.path.join(self.results, "aes_key_for_bob.txt")
        with open(self.key_file, "wb") as f:
            f.write(self.text.encode())

    def _destroy_root(self):
        try:
            self.root.destroy()
        except Exception:
            pass

    def write(self, name, data):
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def make_app(self, environ=None):
        app = exchange_gui.ExchangeApp(self.root, CA, results_dir=self.results,
                                       environ={} if environ is None else environ)
        return app

    def result(self, name):
        with open(os.path.join(self.results, name), "rb") as f:
            return f.read()

    def secrets_absent(self, *texts):
        for secret in (str(self.a), self.text, base64.b64encode(self.key).decode()):
            for text in texts:
                self.assertNotIn(secret, text)

    def all_results_text(self):
        out = []
        for name in os.listdir(self.results):
            if name != "aes_key_for_bob.txt":          # the saved AES key file is meant to hold it
                with open(os.path.join(self.results, name), "rb") as f:
                    out.append(f.read().decode("latin-1"))
        return out

    # ---- Part A2 --------------------------------------------------------------------
    def test_encrypt_file_end_to_end(self):
        app = self.make_app()
        app.recipient.set("bob")
        app.username.set("me.user")
        self.assertEqual(app.key_path.get(), self.key_file)       # default follows recipient
        app.src_path.set(self.src_file)
        app.on_encrypt()
        self.assertIn("Success", app.status.get())
        blob = self.result("bob_me.user_report.txt.enc")
        self.assertEqual(len(blob), len(PLAINTEXT) + 28)
        self.assertEqual(file_crypto.decrypt_file_bytes(self.key, blob), PLAINTEXT)
        self.secrets_absent(app.status.get(), *[p[1] for p in self.boxes.prompts])

    def test_key_path_follows_recipient_until_the_user_chooses(self):
        app = self.make_app()
        app.recipient.set("bob")
        self.assertEqual(app.key_path.get(), self.key_file)
        app.recipient.set("alice")
        self.assertEqual(app.key_path.get(), os.path.join(self.results, "aes_key_for_alice.txt"))
        app.recipient.set("bad.name")                             # invalid: no default
        self.assertEqual(app.key_path.get(), "")
        # the user browses: the default stops following
        other = self.write("other_key.txt", self.text.encode())
        self.files.queue.append(other)
        app.browse_key_path()
        self.assertEqual(app.key_path.get(), other)
        app.recipient.set("carol")
        self.assertEqual(app.key_path.get(), other)

    def test_typing_into_the_key_path_stops_the_default_following(self):
        app = self.make_app()
        app.recipient.set("bob")
        app.key_path.set("C:/my/own/key.txt")                     # as if typed
        app.recipient.set("alice")
        self.assertEqual(app.key_path.get(), "C:/my/own/key.txt")
        app.key_path.set("")                                      # emptied: follows again
        app.recipient.set("dave")
        self.assertEqual(app.key_path.get(), os.path.join(self.results, "aes_key_for_dave.txt"))

    def test_browse_buttons_fill_their_fields_and_cancel_changes_nothing(self):
        app = self.make_app()
        for method, field, path in (
                (app.browse_src, app.src_path, "a.txt"),
                (app.browse_private_key, app.private_key_file, "k.txt"),
                (app.browse_elgamal, app.elgamal_path, "e.txt"),
                (app.browse_enc, app.enc_path, "x.enc")):
            with self.subTest(path):
                self.files.queue.append(path)
                method()
                self.assertEqual(field.get(), path)
                method()                                          # queue empty -> cancelled
                self.assertEqual(field.get(), path)

    def test_encrypt_overwrite_asked_and_declined(self):
        app = self.make_app()
        app.recipient.set("bob")
        app.username.set("me.user")
        app.src_path.set(self.src_file)
        with open(os.path.join(self.results, "bob_me.user_report.txt.enc"), "wb") as f:
            f.write(b"OLD")
        self.boxes.answer = False
        app.on_encrypt()
        self.assertEqual(self.result("bob_me.user_report.txt.enc"), b"OLD")
        self.assertIn("nothing was written", app.status.get())
        self.assertEqual(len(self.boxes.prompts), 1)
        self.boxes.answer = True
        app.on_encrypt()
        self.assertNotEqual(self.result("bob_me.user_report.txt.enc"), b"OLD")

    def test_encrypt_errors_are_shown_and_write_nothing(self):
        app = self.make_app()
        app.recipient.set("bob")
        app.username.set("bad name")
        app.src_path.set(self.src_file)
        app.on_encrypt()
        self.assertIn("Error", app.status.get())
        app.username.set("me")
        app.key_path.set(os.path.join(self.dir, "missing_key.txt"))
        app.on_encrypt()
        self.assertIn("Error", app.status.get())
        self.assertEqual(sorted(os.listdir(self.results)), ["aes_key_for_bob.txt"])

    # ---- Part B ---------------------------------------------------------------------
    def decrypt_with(self, app):
        app.elgamal_path.set(self.elgamal_file)
        app.enc_path.set(self.enc_file)
        app.on_decrypt()

    def test_decrypt_end_to_end_with_a_key_file(self):
        app = self.make_app()
        app.private_key_file.set(self.private_file)
        self.decrypt_with(app)
        self.assertIn("Success", app.status.get())
        self.assertEqual(self.result("report.bin.enc.decrypted"), PLAINTEXT)
        self.secrets_absent(app.status.get(), *[p[1] for p in self.boxes.prompts],
                            *self.all_results_text())

    def test_decrypt_end_to_end_with_a_pasted_key_and_field_is_cleared(self):
        app = self.make_app()
        app.pasted.set(str(self.a))
        self.decrypt_with(app)
        self.assertEqual(self.result("report.bin.enc.decrypted"), PLAINTEXT)
        self.assertEqual(app.pasted.get(), "")
        self.secrets_absent(app.status.get(), *self.all_results_text())

    def test_masked_field_is_cleared_after_a_failed_decryption_too(self):
        app = self.make_app()
        app.pasted.set(str(self.a + 1))                           # wrong key
        self.decrypt_with(app)
        self.assertIn("Error", app.status.get())
        self.assertEqual(app.pasted.get(), "")
        self.assertEqual(os.listdir(self.results), ["aes_key_for_bob.txt"])
        self.secrets_absent(app.status.get(), str(self.a + 1))

    def test_masked_field_is_cleared_when_nothing_else_is_given(self):
        app = self.make_app()
        app.pasted.set("abc")
        app.on_decrypt()                                          # no files chosen
        self.assertEqual(app.pasted.get(), "")

    def test_the_pasted_field_is_masked_and_never_prefilled(self):
        app = self.make_app({exchange_gui.ENV_PRIVATE_KEY_FILE: self.private_file})
        self.assertEqual(str(app.pasted_entry.cget("show")), "*")
        self.assertEqual(app.pasted.get(), "")

    def test_key_file_path_is_prefilled_from_the_environment(self):
        app = self.make_app({exchange_gui.ENV_PRIVATE_KEY_FILE: self.private_file})
        self.assertEqual(app.private_key_file.get(), self.private_file)
        self.assertEqual(self.make_app().private_key_file.get(), "")

    def test_key_file_wins_over_the_pasted_key(self):
        app = self.make_app()
        app.private_key_file.set(self.private_file)
        app.pasted.set(str(self.a + 1))                           # wrong, but ignored
        self.decrypt_with(app)
        self.assertEqual(self.result("report.bin.enc.decrypted"), PLAINTEXT)
        self.assertEqual(app.pasted.get(), "")

    def test_output_name_follows_the_encrypted_file_until_edited(self):
        app = self.make_app()
        self.files.queue.append(self.enc_file)
        app.browse_enc()
        self.assertEqual(app.out_name.get(), "report.bin.enc.decrypted")
        app.out_name.set("mine.bin")                              # as if typed
        app.enc_path.set(os.path.join(self.dir, "other.enc"))
        self.assertEqual(app.out_name.get(), "mine.bin")

    def test_custom_output_name_is_used(self):
        app = self.make_app()
        app.private_key_file.set(self.private_file)
        app.out_name.set("chosen_name.bin")
        app.elgamal_path.set(self.elgamal_file)
        app.enc_path.set(self.enc_file)                           # must not override the edit
        app.on_decrypt()
        self.assertEqual(self.result("chosen_name.bin"), PLAINTEXT)

    def test_decrypt_overwrite_asked_and_declined(self):
        app = self.make_app()
        app.private_key_file.set(self.private_file)
        with open(os.path.join(self.results, "report.bin.enc.decrypted"), "wb") as f:
            f.write(b"OLD")
        self.boxes.answer = False
        self.decrypt_with(app)
        self.assertEqual(self.result("report.bin.enc.decrypted"), b"OLD")
        self.assertIn("nothing was written", app.status.get())
        self.boxes.answer = True
        app.on_decrypt()
        self.assertEqual(self.result("report.bin.enc.decrypted"), PLAINTEXT)
        self.assertEqual(len(self.boxes.prompts), 2)

    def test_tampered_file_shows_the_authentication_message(self):
        app = self.make_app()
        app.private_key_file.set(self.private_file)
        bad = bytearray(file_crypto.encrypt_file_bytes(self.key, PLAINTEXT))
        bad[14] ^= 1
        app.elgamal_path.set(self.elgamal_file)
        app.enc_path.set(self.write("bad.enc", bytes(bad)))
        app.on_decrypt()
        self.assertIn("authentication failed", app.status.get())
        self.assertEqual(os.listdir(self.results), ["aes_key_for_bob.txt"])

    def test_closing_the_window_empties_the_masked_field(self):
        app = self.make_app()
        app.pasted.set(str(self.a))
        app.root = mock.Mock()                                    # observe destroy()
        app.on_close()
        self.assertEqual(app.pasted.get(), "")
        app.root.destroy.assert_called_once_with()

    def test_close_button_is_bound_to_on_close(self):
        app = self.make_app()
        self.assertNotEqual(self.root.protocol("WM_DELETE_WINDOW"), "")   # a handler is set
        self.assertTrue(callable(app.on_close))

    def test_unexpected_dialogs_fail_loudly(self):
        with self.assertRaises(AssertionError):
            exchange_gui.messagebox.showerror("x", "y")
        with self.assertRaises(AssertionError):
            exchange_gui.filedialog.asksaveasfilename()

    def test_window_never_writes_the_private_key_anywhere(self):
        app = self.make_app()
        app.pasted.set(str(self.a))
        self.decrypt_with(app)
        for root_dir, _, names in os.walk(self.dir):
            for name in names:
                path = os.path.join(root_dir, name)
                if path == self.private_file or name == "aes_key_for_bob.txt":
                    continue
                with open(path, "rb") as f:
                    self.assertNotIn(str(self.a).encode(), f.read(), path)


if __name__ == "__main__":
    unittest.main()
