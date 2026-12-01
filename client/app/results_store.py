"""Write files into results/. Only this module touches results/."""

import os
import uuid

from errors import StoreError, ValidationError
from validation import check_my_username, check_recipient

DEFAULT_RESULTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "results")


def _paths(recipient, results_dir):
    try:
        check_recipient(recipient)          # also blocks path tricks like "..\\x"
    except ValidationError as exc:
        raise StoreError(str(exc)) from None
    return {
        "cert": os.path.join(results_dir, f"{recipient}.cert"),
        "aes": os.path.join(results_dir, f"aes_key_for_{recipient}.txt"),
        "elgamal": os.path.join(results_dir, f"aes_key_for_{recipient}.elgamal.txt"),
    }


def _ensure_dir(results_dir):
    try:
        os.makedirs(results_dir, exist_ok=True)
    except OSError as exc:
        raise StoreError(f"cannot create results folder: {exc}") from exc


def existing_targets(recipient, results_dir=DEFAULT_RESULTS_DIR,
                     which=("cert", "aes", "elgamal")):
    """List the target files (of those named in `which`) that already exist."""
    paths = _paths(recipient, results_dir)
    return [paths[k] for k in which if os.path.exists(paths[k])]


def save_certificate(recipient, cert_bytes, results_dir=DEFAULT_RESULTS_DIR):
    """Write results/<recipient>.cert byte for byte."""
    path = _paths(recipient, results_dir)["cert"]
    _ensure_dir(results_dir)
    try:
        with open(path, "wb") as f:
            f.write(cert_bytes)
    except OSError as exc:
        raise StoreError(f"cannot write {path}: {exc}") from exc
    return path


def save_key_pair(recipient, aes_text, elgamal_bytes, results_dir=DEFAULT_RESULTS_DIR):
    """Write the AES-key file and the .elgamal.txt file together or not at all."""
    paths = _paths(recipient, results_dir)
    _ensure_dir(results_dir)
    finals = [paths["aes"], paths["elgamal"]]
    contents = [aes_text.encode("ascii"), elgamal_bytes]
    tag = uuid.uuid4().hex
    temps = [f"{p}.{tag}.tmp" for p in finals]
    backups = {}
    try:
        # 1. write both temp files
        for tmp, data in zip(temps, contents):
            with open(tmp, "wb") as f:
                f.write(data)
        # 2. move existing finals aside, 3. move temps into place
        for final in finals:
            if os.path.exists(final):
                backups[final] = f"{final}.{tag}.bak"
                os.replace(final, backups[final])
        for tmp, final in zip(temps, finals):
            os.replace(tmp, final)
    except OSError as exc:
        # roll back: remove anything new, restore old files
        for final in finals:
            if final not in backups and os.path.exists(final):
                _silent_remove(final)
        for final, bak in backups.items():
            if os.path.exists(bak):
                try:
                    os.replace(bak, final)
                except OSError:
                    pass
        for tmp in temps:
            _silent_remove(tmp)
        raise StoreError(f"cannot write the key files (nothing was saved): {exc}") from exc
    for bak in backups.values():
        _silent_remove(bak)
    return finals


def _silent_remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


# ---- Part A2 / Part B additions --------------------------------------------------------

def _plain_name(name, what):
    """A plain file name: no folder part, not empty, not '.' or '..', no ':' (drive / stream)."""
    if (not name or name in (".", "..") or "/" in name or "\\" in name
            or ":" in name or "\0" in name):
        raise StoreError(f"{what} must be a plain file name (no folder, no '..')")
    return name


def _inside(results_dir, path):
    root = os.path.realpath(results_dir)
    target = os.path.realpath(path)
    if os.path.commonpath([root, target]) != root or target == root:
        raise StoreError("output path would be outside the results folder")


def _atomic_write(results_dir, path, data):
    _inside(results_dir, path)
    _ensure_dir(results_dir)
    tmp = f"{path}.{uuid.uuid4().hex}.tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except OSError as exc:
        _silent_remove(tmp)
        raise StoreError(f"cannot write {path}: {exc}") from exc
    return path


def encrypted_file_name(recipient, username, original_name):
    """<recipient>_<username>_<original_name>.enc, checked (R70)."""
    try:
        check_recipient(recipient)
        check_my_username(username)
    except ValidationError as exc:
        raise StoreError(str(exc)) from None
    _plain_name(original_name, "the original file name")
    return f"{recipient}_{username}_{original_name}.enc"


def output_exists(name, results_dir=DEFAULT_RESULTS_DIR):
    return os.path.exists(os.path.join(results_dir, _plain_name(name, "output name")))


def save_encrypted_file(recipient, username, original_name, data,
                        results_dir=DEFAULT_RESULTS_DIR):
    """Write results/<recipient>_<username>_<original_name>.enc (temp file, then rename)."""
    name = encrypted_file_name(recipient, username, original_name)
    return _atomic_write(results_dir, os.path.join(results_dir, name), data)


def save_decrypted_file(name, data, results_dir=DEFAULT_RESULTS_DIR):
    """Write results/<name> (temp file, then rename)."""
    path = os.path.join(results_dir, _plain_name(name, "output name"))
    return _atomic_write(results_dir, path, data)
