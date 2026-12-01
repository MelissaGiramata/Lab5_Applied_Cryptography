"""Logic of the exchange window (Parts A2 and B). No tkinter, no network.

encrypt_file:      encrypt a file with the AES key saved for a recipient (R66-R71)
decrypt_received:  recover the AES key from the professor's El Gamal-encrypted key file
                   with my private key, then decrypt the file (R72-R80)

All problems are raised as ClientError with a readable message. Messages never contain
a private key, the 44-character key text or the AES key (R80).
"""

import os

import aes_key
import elgamal_decrypt
import file_crypto
import results_store
import validation
from errors import DecryptionError, StoreError

MAX_KEY_FILE_BYTES = 64 * 1024


def default_key_path(recipient, results_dir=results_store.DEFAULT_RESULTS_DIR):
    """results/aes_key_for_<recipient>.txt (recipient checked)."""
    validation.check_recipient(recipient)
    return os.path.join(results_dir, f"aes_key_for_{recipient}.txt")


def default_output_name(enc_path):
    """<name of the encrypted file>.decrypted"""
    return os.path.basename(enc_path) + ".decrypted"


def _read_limited(path, limit, what):
    if not path:
        raise StoreError(f"no {what} chosen")
    try:
        if os.path.getsize(path) > limit:
            raise StoreError(f"the {what} is too large (limit {limit} bytes)")
        with open(path, "rb") as f:
            return f.read()
    except OSError as exc:
        raise StoreError(f"cannot read the {what} {path}: {exc}") from exc


def read_aes_key_file(path):
    """The 32 AES key bytes from a key file: 44 strict-Base64 characters, one optional
    trailing line ending (R67)."""
    raw = _read_limited(path, MAX_KEY_FILE_BYTES, "AES key file")
    for ending in (b"\r\n", b"\n"):
        if raw.endswith(ending):
            raw = raw[:-len(ending)]
            break
    try:
        return aes_key.from_base64_text(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError):
        raise StoreError("the AES key file does not contain a valid key "
                         "(44 Base64 characters for 32 bytes)") from None


# ---- Part A2 ----------------------------------------------------------------------------

def encrypt_file(recipient, username, key_path, src_path, results_dir, confirm):
    """Encrypt src_path with the AES key in key_path.

    confirm(output_name) -> bool is asked when the output already exists.
    Returns the output path, or None if the user declined to overwrite.
    """
    validation.check_recipient(recipient)
    validation.check_my_username(username)
    key = read_aes_key_file(key_path)
    data = _read_limited(src_path, file_crypto.MAX_FILE_BYTES, "file to encrypt")
    original = os.path.basename(src_path)
    name = results_store.encrypted_file_name(recipient, username, original)
    if results_store.output_exists(name, results_dir) and not confirm(name):
        return None
    blob = file_crypto.encrypt_file_bytes(key, data)
    return results_store.save_encrypted_file(recipient, username, original, blob, results_dir)


# ---- Part B -----------------------------------------------------------------------------

def load_private_key(key_file_text, pasted_text, p):
    """The private key a: from the file if its field is filled in (the file wins),
    otherwise from the pasted text. Neither: error. The value is never echoed."""
    key_file_text = (key_file_text or "").strip()
    if key_file_text:
        return elgamal_decrypt.read_private_key_file(key_file_text, p)
    if (pasted_text or "").strip():
        a = elgamal_decrypt.parse_private_key_text(pasted_text)
        elgamal_decrypt.check_private_key_range(a, p)
        return a
    raise DecryptionError("no private key given: choose a key file or paste the key")


def decrypt_received(key_file_text, pasted_text, elgamal_path, enc_path, out_name,
                     ca_info, results_dir, confirm):
    """Recover the AES key with my private key and decrypt the file.

    Returns the output path, or None if the user declined to overwrite.
    Nothing is written unless GCM authentication succeeded.
    """
    a = load_private_key(key_file_text, pasted_text, ca_info.p)
    lines = elgamal_decrypt.parse_key_file(
        _read_limited(elgamal_path, MAX_KEY_FILE_BYTES, "El Gamal key file"))
    text = elgamal_decrypt.decrypt_lines(lines, a, ca_info.p)
    del a
    key = elgamal_decrypt.recover_aes_key(text)
    del text
    data = _read_limited(enc_path, file_crypto.MAX_FILE_BYTES + file_crypto.OVERHEAD,
                         "encrypted file")
    plaintext = file_crypto.decrypt_file_bytes(key, data)
    del key
    name = (out_name or "").strip() or default_output_name(enc_path)
    if results_store.output_exists(name, results_dir) and not confirm(name):
        return None
    return results_store.save_decrypted_file(name, plaintext, results_dir)
