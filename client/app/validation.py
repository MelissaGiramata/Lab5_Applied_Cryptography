"""Check what the user typed (R6)."""

import re

from errors import ValidationError

_MY_USER_RE = re.compile(r"[A-Za-z0-9_.-]{1,32}")
_RECIPIENT_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")


def check_port(text):
    """Integer 1-65535."""
    text = str(text).strip()
    if not text.isascii() or not text.isdigit():
        raise ValidationError("port must be a whole number from 1 to 65535")
    port = int(text)
    if not 1 <= port <= 65535:
        raise ValidationError("port must be a whole number from 1 to 65535")
    return port


def check_my_username(text):
    """1-32 characters from A-Z a-z 0-9 _ . - (dots allowed)."""
    if not _MY_USER_RE.fullmatch(text):
        raise ValidationError(
            "my username must be 1-32 characters from A-Z a-z 0-9 _ . -")
    return text


def check_recipient(text):
    """1-32 characters from A-Z a-z 0-9 _ - (NO dots)."""
    if not _RECIPIENT_RE.fullmatch(text):
        raise ValidationError(
            "recipient Andrew ID must be 1-32 characters from A-Z a-z 0-9 _ - (no dots)")
    return text
