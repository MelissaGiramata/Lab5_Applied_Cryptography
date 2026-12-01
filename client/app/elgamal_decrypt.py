"""El Gamal decryption (R48, R49). Imported ONLY by tools/ and tests/.

gui.py, main.py and the modules they import must never import this module: the window
never uses a private key (R46, R72). Messages never contain keys or key text (R82).
"""

import base64
import re

import aes_key
from errors import DecryptionError

GROUP_COUNT = 11
_BOM = b"\xef\xbb\xbf"
_NEWLINE = re.compile(rb"\r\n|\n|\r")


def decrypt_line(line, a, p):
    """One 12-char Base64 line -> the 4-character group."""
    try:
        raw = base64.b64decode(line, validate=True)
    except ValueError:
        raise DecryptionError("a line is not valid Base64") from None
    if len(raw) != 8:
        raise DecryptionError("a line must decode to 8 bytes")
    sigma = int.from_bytes(raw[:4], "big")
    y2 = int.from_bytes(raw[4:], "big")
    delta = pow(sigma, a, p)
    if delta == 0:
        raise DecryptionError("damaged key file (a value is 0 modulo p)")
    x = (pow(delta, -1, p) * y2) % p
    try:
        return x.to_bytes(4, "big").decode("ascii")
    except UnicodeDecodeError:
        raise DecryptionError("could not recover the AES key: wrong private key "
                              "or damaged key file") from None


def decrypt_lines(lines, a, p):
    """11 lines -> the 44-character Base64 AES key text."""
    return "".join(decrypt_line(line, a, p) for line in lines)


def parse_key_file(data):
    """Raw bytes of the El Gamal key file -> list of 11 line texts.

    Lenient about line endings (R76): BOM, CRLF/LF/lone CR (even mixed), no final
    line ending, spaces around lines, empty lines at the very end. Strict about the rest.
    """
    if data.startswith(_BOM):
        data = data[len(_BOM):]
    try:
        text_lines = [part.decode("ascii").strip(" \t")
                      for part in _NEWLINE.split(data)]
    except UnicodeDecodeError:
        raise DecryptionError("key file is not plain ASCII text") from None
    while text_lines and text_lines[-1] == "":
        text_lines.pop()
    if len(text_lines) != GROUP_COUNT:
        raise DecryptionError(f"key file must have exactly {GROUP_COUNT} lines, "
                              f"found {len(text_lines)}")
    for number, line in enumerate(text_lines, start=1):
        if line == "":
            raise DecryptionError(f"line {number} is empty")
        try:
            raw = base64.b64decode(line, validate=True)
        except ValueError:
            raise DecryptionError(f"line {number} is not valid Base64") from None
        if len(raw) != 8:
            raise DecryptionError(f"line {number} must decode to 8 bytes")
    return text_lines


def recover_aes_key(text44):
    """44-char text -> the 32 AES key bytes."""
    try:
        return aes_key.from_base64_text(text44)
    except ValueError as exc:
        message = str(exc)
        if "wrong length" in message:
            raise DecryptionError("recovered key has the wrong length "
                                  f"({message.split('(')[1].split(')')[0]})") from None
        raise DecryptionError("could not recover the AES key: wrong private key "
                              "or damaged key file") from None


def parse_private_key_text(text):
    """A single decimal integer (surrounding whitespace allowed), no range check."""
    text = text.strip()
    if not text or not text.isascii() or not text.isdigit():
        raise DecryptionError("the private key must be a single decimal integer")
    return int(text)


def check_private_key_range(a, p):
    """1 <= a <= p - 1. Never echoes the value."""
    if not 1 <= a <= p - 1:
        raise DecryptionError("the private key is outside the range 1..p-1")


def read_private_key_file(path, p):
    """Read a from `path` and range-check it. Never echoes the value."""
    try:
        with open(path, "r", encoding="ascii") as f:
            text = f.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise DecryptionError(f"cannot read the private key file: {type(exc).__name__}") from None
    a = parse_private_key_text(text)
    check_private_key_range(a, p)
    return a
