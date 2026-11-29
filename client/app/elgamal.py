"""El Gamal encryption of 4-byte groups (formulas exactly as in Requirements_v2).

Public functions never take b: a fresh b is drawn for every group.
"""

import base64
import secrets

from errors import EncryptionError

GROUP_COUNT = 11


def random_b(p):
    """Uniform random b from floor(0.10*p) to ceil(0.90*p), inclusive, integers only."""
    low = (p * 10) // 100                  # floor(0.10 * p)
    high = -((-p * 90) // 100)             # ceil(0.90 * p)
    if low < 2 or high > p - 2 or low > high:
        raise EncryptionError("cannot choose a safe exponent b for this p")
    return low + secrets.randbelow(high - low + 1)


def _encrypt_with_b(x, alpha, beta, p, b):
    """TEST-ONLY helper: encrypt x with a fixed b (used for the hand-checked example).

    sigma = alpha^b mod p;  delta = beta^b mod p;  y2 = delta * x mod p.
    """
    sigma = pow(alpha, b, p)
    delta = pow(beta, b, p)
    y2 = (delta * x) % p
    return sigma, y2


def _pack_line(sigma, y2):
    """4 bytes sigma || 4 bytes y2 (big-endian), standard Base64 -> 12 characters."""
    try:
        raw = sigma.to_bytes(4, "big") + y2.to_bytes(4, "big")
    except OverflowError:
        raise EncryptionError("value does not fit in 4 bytes") from None
    return base64.b64encode(raw).decode("ascii")


def encrypt_line(x, alpha, beta, p):
    """Encrypt one group value x with a NEW random b; return one 12-char Base64 line."""
    if not 0 <= x < p:
        raise EncryptionError("message value x must be less than p")
    sigma, y2 = _encrypt_with_b(x, alpha, beta, p, random_b(p))
    return _pack_line(sigma, y2)


def encrypt_text(text44, alpha, beta, p):
    """Encrypt the 44-character Base64 AES key text; return 11 lines (no CRLF)."""
    if len(text44) != 44 or not text44.isascii():
        raise EncryptionError("AES key text must be exactly 44 ASCII characters")
    groups = [text44[i:i + 4] for i in range(0, 44, 4)]
    xs = [int.from_bytes(g.encode("ascii"), "big") for g in groups]
    return [encrypt_line(x, alpha, beta, p) for x in xs]


def join_lines(lines):
    """Every line followed by CRLF (including the last), as bytes."""
    if len(lines) != GROUP_COUNT:
        raise EncryptionError(f"expected {GROUP_COUNT} lines, got {len(lines)}")
    return b"".join(line.encode("ascii") + b"\r\n" for line in lines)
