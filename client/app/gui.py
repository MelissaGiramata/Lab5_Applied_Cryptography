"""The tkinter window. It contains no cryptography: it calls the other modules.

Only the main (UI) thread touches the window. The worker thread does the network
work and puts its result in a queue; the UI thread picks it up with root.after.
"""

import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk

import aes_key
import certificate
import elgamal
import network
import results_store
import validation
from errors import ClientError

POLL_MS = 100


# ---- plain functions (no tkinter), easy to test ---------------------------------------

def fetch_and_verify(host, port, my_username, recipient, ca_info, timeout=network.DEFAULT_TIMEOUT):
    """Network + verification. Runs on the worker thread.
    Returns (cert_bytes, VerifiedCertificate); raises ClientError on any problem."""
    cert_bytes = network.get_certificate(host, port, my_username, recipient, timeout=timeout)
    verified = certificate.verify_certificate(cert_bytes, ca_info, recipient)
    return cert_bytes, verified


def make_encrypted_key(verified, ca_info):
    """New AES key -> (44-char Base64 text, ElGamal file bytes). p and alpha come from the CA file."""
    text = aes_key.to_base64_text(aes_key.new_aes_key())
    lines = elgamal.encrypt_text(text, ca_info.alpha, verified.beta, ca_info.p)
    return text, elgamal.join_lines(lines)


# ---- the window ----------------------------------------------------------------------

class App:
    def __init__(self, root, ca_info, results_dir=results_store.DEFAULT_RESULTS_DIR,
                 timeout=network.DEFAULT_TIMEOUT):
        self.root = root
        self.ca_info = ca_info
        self.results_dir = results_dir
        self.timeout = timeout

        self.results = queue.Queue()
        self.generation = 0            # bumped whenever an input is edited
        self.fetching = False
        self.verified = None           # VerifiedCertificate, or None
        self.recipient_verified = None

        root.title("El Gamal AES-key encryptor")
        self.host = tk.StringVar()
        self.port = tk.StringVar(value="8080")
        self.username = tk.StringVar()
        self.recipient = tk.StringVar()
        self.status = tk.StringVar(value="Enter the details and fetch the certificate.")

        frame = ttk.Frame(root, padding=12)
        frame.grid(sticky="nsew")
        fields = (("Server IP", self.host), ("Port", self.port),
                  ("My username", self.username), ("Recipient's Andrew ID", self.recipient))
        for row, (label, var) in enumerate(fields):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=2)
            ttk.Entry(frame, textvariable=var, width=34).grid(row=row, column=1, pady=2)
            var.trace_add("write", self._on_input_edited)

        self.fetch_button = ttk.Button(frame, text="Fetch & verify certificate",
                                       command=self.on_fetch)
        self.fetch_button.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(10, 2))
        self.encrypt_button = ttk.Button(frame, text="Encrypt AES key", command=self.on_encrypt,
                                         state="disabled")
        self.encrypt_button.grid(row=5, column=0, columnspan=2, sticky="ew", pady=2)
        ttk.Label(frame, textvariable=self.status, wraplength=380, justify="left").grid(
            row=6, column=0, columnspan=2, sticky="w", pady=(10, 0))

        self._poll_id = root.after(POLL_MS, self._poll)

    def close(self):
        """Stop the polling timer (used when the window is being closed)."""
        if self._poll_id is not None:
            self.root.after_cancel(self._poll_id)
            self._poll_id = None

    # -- state ---------------------------------------------------------------------
    def _set_status(self, text):
        self.status.set(text)

    def _refresh_buttons(self):
        self.fetch_button.config(state="disabled" if self.fetching else "normal")
        can_encrypt = self.verified is not None and not self.fetching
        self.encrypt_button.config(state="normal" if can_encrypt else "disabled")

    def _on_input_edited(self, *_):
        """Any edit throws away the verification (and ignores a fetch still in progress)."""
        self.generation += 1
        if self.verified is not None:
            self.verified = None
            self._set_status("Inputs changed: fetch & verify the certificate again.")
        self._refresh_buttons()

    # -- fetch ---------------------------------------------------------------------
    def on_fetch(self):
        if self.fetching:
            return
        host = self.host.get().strip()
        try:
            if not host:
                raise validation.ValidationError("server IP is required")
            port = validation.check_port(self.port.get())
            me = validation.check_my_username(self.username.get().strip())
            recipient = validation.check_recipient(self.recipient.get().strip())
        except ClientError as exc:
            self._set_status(f"Error: {exc}")
            return

        self.verified = None
        self.fetching = True
        gen = self.generation
        self._refresh_buttons()
        self._set_status("Fetching certificate...")

        def work():
            try:
                cert_bytes, verified = fetch_and_verify(host, port, me, recipient,
                                                        self.ca_info, self.timeout)
                self.results.put(("ok", gen, recipient, cert_bytes, verified))
            except ClientError as exc:
                self.results.put(("error", gen, str(exc)))
            except Exception as exc:                       # never let the thread die silently
                self.results.put(("error", gen, f"unexpected error: {exc}"))

        threading.Thread(target=work, daemon=True).start()

    def _poll(self):
        try:
            while True:
                self._handle_result(self.results.get_nowait())
        except queue.Empty:
            pass
        self._poll_id = self.root.after(POLL_MS, self._poll)

    def _handle_result(self, item):
        self.fetching = False
        stale = item[1] != self.generation          # inputs were edited during the fetch
        if stale:
            self._set_status("Inputs changed during the fetch: fetch & verify again.")
        elif item[0] == "error":
            self.verified = None
            self._set_status(f"Error: {item[2]}")
        else:
            _, _, recipient, cert_bytes, verified = item
            self._save_certificate(recipient, cert_bytes, verified)
        self._refresh_buttons()

    def _save_certificate(self, recipient, cert_bytes, verified):
        try:
            existing = results_store.existing_targets(recipient, self.results_dir, which=("cert",))
            save = True
            if existing and not messagebox.askyesno(
                    "Overwrite?", f"{existing[0]} already exists. Overwrite it?"):
                save = False
            if save:
                results_store.save_certificate(recipient, cert_bytes, self.results_dir)
        except ClientError as exc:
            self.verified = None
            self._set_status(f"Error: {exc}")
            return
        self.verified = verified
        self.recipient_verified = recipient
        note = "" if save else " (existing certificate file kept, not overwritten)"
        self._set_status(f"Certificate for {recipient} verified successfully{note}.")

    # -- encrypt -------------------------------------------------------------------
    def on_encrypt(self):
        if self.verified is None or self.fetching:
            return
        recipient = self.recipient_verified
        try:
            existing = results_store.existing_targets(
                recipient, self.results_dir, which=("aes", "elgamal"))
            if existing and not messagebox.askyesno(
                    "Overwrite?", "These files already exist:\n" + "\n".join(existing)
                    + "\n\nOverwrite them?"):
                self._set_status("Cancelled: nothing was written.")
                return
            text, blob = make_encrypted_key(self.verified, self.ca_info)
            paths = results_store.save_key_pair(recipient, text, blob, self.results_dir)
        except ClientError as exc:
            self._set_status(f"Error: {exc}")
            return
        self._set_status("Success: created\n" + "\n".join(paths))
