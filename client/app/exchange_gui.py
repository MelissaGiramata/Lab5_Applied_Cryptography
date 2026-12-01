"""The exchange window (Parts A2 and B): a separate program from the main El Gamal app.

Encrypt a file with a saved AES key, and decrypt files received from the professor.
It never talks to the server. It contains no cryptography: it calls exchange_core.

The private key is only read inside the Decrypt click, is never stored, shown, logged or
written, and the masked field is emptied after every decryption and when the window closes.
"""

import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import exchange_core
import results_store
from errors import ClientError

ENV_PRIVATE_KEY_FILE = "CRYPTO_PRIVATE_KEY_FILE"


class ExchangeApp:
    def __init__(self, root, ca_info, results_dir=results_store.DEFAULT_RESULTS_DIR,
                 environ=None):
        self.root = root
        self.ca_info = ca_info
        self.results_dir = results_dir
        environ = os.environ if environ is None else environ

        self._programmatic = False          # True while the window itself sets a field
        self._key_path_by_user = False
        self._out_name_by_user = False

        root.title("File exchange: encrypt a file / decrypt received files")
        self.recipient = tk.StringVar()
        self.username = tk.StringVar()
        self.key_path = tk.StringVar()
        self.src_path = tk.StringVar()
        self.private_key_file = tk.StringVar(value=environ.get(ENV_PRIVATE_KEY_FILE, ""))
        self.pasted = tk.StringVar()
        self.elgamal_path = tk.StringVar()
        self.enc_path = tk.StringVar()
        self.out_name = tk.StringVar()
        self.status = tk.StringVar(value="Ready.")

        frame = ttk.Frame(root, padding=12)
        frame.grid(sticky="nsew")

        enc = ttk.LabelFrame(frame, text="Encrypt a file", padding=8)
        enc.grid(row=0, column=0, sticky="ew")
        self._entry(enc, 0, "Recipient Andrew ID", self.recipient)
        self._entry(enc, 1, "My username", self.username)
        self.key_path_entry = self._entry(enc, 2, "AES key file", self.key_path,
                                          self.browse_key_path)
        self._entry(enc, 3, "File to encrypt", self.src_path, self.browse_src)
        self.encrypt_button = ttk.Button(enc, text="Encrypt file", command=self.on_encrypt)
        self.encrypt_button.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(6, 0))

        dec = ttk.LabelFrame(frame, text="Decrypt received files", padding=8)
        dec.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self._entry(dec, 0, "Private key file", self.private_key_file, self.browse_private_key)
        self.pasted_entry = self._entry(dec, 1, "...or paste the key", self.pasted, show="*")
        self._entry(dec, 2, "El Gamal key file", self.elgamal_path, self.browse_elgamal)
        self._entry(dec, 3, "Encrypted file", self.enc_path, self.browse_enc)
        self._entry(dec, 4, "Save result as", self.out_name)
        self.decrypt_button = ttk.Button(dec, text="Decrypt", command=self.on_decrypt)
        self.decrypt_button.grid(row=5, column=0, columnspan=3, sticky="ew", pady=(6, 0))

        ttk.Label(frame, textvariable=self.status, wraplength=480, justify="left").grid(
            row=2, column=0, sticky="w", pady=(10, 0))

        # defaults that follow other fields until the user takes over (R67, R78)
        self.recipient.trace_add("write", self._on_recipient_changed)
        self.key_path.trace_add("write", self._on_key_path_changed)
        self.enc_path.trace_add("write", self._on_enc_path_changed)
        self.out_name.trace_add("write", self._on_out_name_changed)

        root.protocol("WM_DELETE_WINDOW", self.on_close)

    # -- layout helper --------------------------------------------------------------
    def _entry(self, parent, row, label, var, browse=None, show=None):
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=2)
        entry = ttk.Entry(parent, textvariable=var, width=52, show=show or "")
        entry.grid(row=row, column=1, pady=2, padx=4)
        if browse is not None:
            ttk.Button(parent, text="Browse", command=browse).grid(row=row, column=2)
        return entry

    # -- defaults that follow other fields -------------------------------------------
    def _set(self, var, value):
        """Set a field from the window itself (not counted as the user's own edit)."""
        self._programmatic = True
        try:
            var.set(value)
        finally:
            self._programmatic = False

    def _on_recipient_changed(self, *_):
        if self._key_path_by_user:
            return
        try:
            path = exchange_core.default_key_path(self.recipient.get().strip(), self.results_dir)
        except ClientError:
            path = ""
        self._set(self.key_path, path)

    def _on_key_path_changed(self, *_):
        if not self._programmatic:
            self._key_path_by_user = bool(self.key_path.get())

    def _on_enc_path_changed(self, *_):
        if not self._out_name_by_user:
            path = self.enc_path.get().strip()
            self._set(self.out_name, exchange_core.default_output_name(path) if path else "")

    def _on_out_name_changed(self, *_):
        if not self._programmatic:
            self._out_name_by_user = bool(self.out_name.get())

    # -- Browse ----------------------------------------------------------------------
    def _browse(self, var, title):
        path = filedialog.askopenfilename(title=title)
        if path:
            var.set(path)               # a choice made by the user

    def browse_key_path(self):
        self._browse(self.key_path, "Choose the AES key file")

    def browse_src(self):
        self._browse(self.src_path, "Choose the file to encrypt")

    def browse_private_key(self):
        self._browse(self.private_key_file, "Choose the private key file")

    def browse_elgamal(self):
        self._browse(self.elgamal_path, "Choose the El Gamal-encrypted key file")

    def browse_enc(self):
        self._browse(self.enc_path, "Choose the encrypted file")

    # -- actions ---------------------------------------------------------------------
    def _confirm_overwrite(self, name):
        return messagebox.askyesno(
            "Overwrite?", f"{name} already exists in the results folder. Overwrite it?")

    def _set_status(self, text):
        self.status.set(text)

    def on_encrypt(self):
        try:
            out = exchange_core.encrypt_file(
                self.recipient.get().strip(), self.username.get().strip(),
                self.key_path.get().strip(), self.src_path.get().strip(),
                self.results_dir, self._confirm_overwrite)
        except ClientError as exc:
            self._set_status(f"Error: {exc}")
            return
        except Exception as exc:                       # never show values, only the type
            self._set_status(f"Error: unexpected failure ({type(exc).__name__})")
            return
        if out is None:
            self._set_status("Cancelled: nothing was written.")
        else:
            self._set_status(f"Success: encrypted file saved as\n{out}")

    def on_decrypt(self):
        try:
            out = exchange_core.decrypt_received(
                self.private_key_file.get().strip(), self.pasted.get(),
                self.elgamal_path.get().strip(), self.enc_path.get().strip(),
                self.out_name.get().strip(), self.ca_info, self.results_dir,
                self._confirm_overwrite)
            if out is None:
                self._set_status("Cancelled: nothing was written.")
            else:
                self._set_status(f"Success: decrypted {os.path.getsize(out)} bytes, saved as\n{out}")
        except ClientError as exc:
            self._set_status(f"Error: {exc}")
        except Exception as exc:                       # no values, no traceback text
            self._set_status(f"Error: unexpected failure ({type(exc).__name__})")
        finally:
            self.pasted.set("")                        # the key never outlives the click

    def on_close(self):
        """Empty the masked field and close (R74)."""
        self.pasted.set("")
        self.root.destroy()
