"""Make the AES key and cut its Base64 text into 4-character groups."""

import base64
import os


def new_aes_key():
    """32 cryptographically secure random bytes."""
    return os.urandom(32)


def to_base64_text(key):
    """Standard (not URL-safe) Base64 of a 32-byte key: always 44 characters."""
    if len(key) != 32:
        raise ValueError("AES key must be exactly 32 bytes")
    return base64.b64encode(key).decode("ascii")


def split_groups(text):
    """The 44-character text as 11 groups of 4 characters."""
    if len(text) != 44:
        raise ValueError("AES key text must be exactly 44 characters")
    return [text[i:i + 4] for i in range(0, 44, 4)]


def group_to_int(group):
    """4 ASCII characters -> big-endian unsigned integer x."""
    raw = group.encode("ascii")
    if len(raw) != 4:
        raise ValueError("a group must be exactly 4 characters")
    return int.from_bytes(raw, "big")


def from_base64_text(text):
    """Inverse of to_base64_text: strict standard Base64 of exactly 44 characters
    that decodes to exactly 32 bytes. Raises ValueError (message never contains the text)."""
    if len(text) != 44 or not text.isascii():
        raise ValueError("AES key text must be exactly 44 ASCII characters")
    try:
        raw = base64.b64decode(text, validate=True)
    except ValueError:
        raise ValueError("AES key text is not valid Base64") from None
    if len(raw) != 32:
        raise ValueError(f"AES key has the wrong length ({len(raw)} bytes, expected 32)")
    return raw
