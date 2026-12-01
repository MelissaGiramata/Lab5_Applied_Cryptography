"""AES-256-GCM for files, in the crypto_message_spec_v3 section 5 format:

    | 12-byte nonce | ciphertext | 16-byte tag |      (no associated data)

Used by Part A2 (window) and Part B (tool), so both directions share one format.
"""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from errors import DecryptionError, EncryptionError

NONCE_LEN = 12
TAG_LEN = 16
OVERHEAD = NONCE_LEN + TAG_LEN
MAX_FILE_BYTES = 64 * 1024 * 1024


def _check_key(key, error_class):
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise error_class("AES key must be exactly 32 bytes")


def _encrypt_with_nonce(key, nonce, plaintext):
    """TEST-ONLY: fixed nonce, so the spec's section 9 test vector can be checked."""
    _check_key(key, EncryptionError)
    if len(nonce) != NONCE_LEN:
        raise EncryptionError("nonce must be exactly 12 bytes")
    return nonce + AESGCM(bytes(key)).encrypt(nonce, plaintext, None)


def encrypt_file_bytes(key, plaintext):
    """nonce || ciphertext || tag, with a NEW random nonce on every call."""
    return _encrypt_with_nonce(key, os.urandom(NONCE_LEN), plaintext)


def decrypt_file_bytes(key, data):
    """Reverse of encrypt_file_bytes. Raises DecryptionError on a short file or a bad tag."""
    _check_key(key, DecryptionError)
    if len(data) < OVERHEAD:
        raise DecryptionError("encrypted file is too short to be nonce + tag "
                              f"(needs at least {OVERHEAD} bytes)")
    nonce, rest = data[:NONCE_LEN], data[NONCE_LEN:]      # rest = ciphertext || tag
    try:
        return AESGCM(bytes(key)).decrypt(nonce, rest, None)
    except InvalidTag:
        raise DecryptionError("authentication failed: wrong key, or the file has "
                              "been tampered with") from None
