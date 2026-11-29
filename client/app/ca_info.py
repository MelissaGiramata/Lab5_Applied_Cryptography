"""Read the pre-installed CA information file and check p.

p and alpha are never hardcoded: they are always parsed from the file.
"""

import re
from dataclasses import dataclass

from errors import CAInfoError

P_MIN_EXCLUSIVE = 2_054_847_098   # value of "zzzz"; p must be larger
P_MAX_EXCLUSIVE = 2 ** 32         # p must be smaller

_P_RE = re.compile(r"^p = (\d+)$")
_ALPHA_RE = re.compile(r"^alpha = (\d+)$")
_BEGIN = "-----BEGIN PUBLIC KEY-----"
_END = "-----END PUBLIC KEY-----"


@dataclass(frozen=True)
class CAInfo:
    p: int
    alpha: int
    public_key_pem: bytes


def load_ca_info(path):
    """Parse p, alpha and the CA's PEM public key from the CA file."""
    try:
        with open(path, "rb") as f:
            text = f.read().decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CAInfoError(f"cannot read CA file {path}: {exc}") from exc

    lines = [ln.strip() for ln in text.splitlines()]

    p = alpha = None
    for ln in lines:
        m = _P_RE.match(ln)
        if m and p is None:
            p = int(m.group(1))
        m = _ALPHA_RE.match(ln)
        if m and alpha is None:
            alpha = int(m.group(1))
    if p is None:
        raise CAInfoError("CA file: line 'p = <integer>' is missing or malformed")
    if alpha is None:
        raise CAInfoError("CA file: line 'alpha = <integer>' is missing or malformed")

    if _BEGIN not in lines or _END not in lines:
        raise CAInfoError("CA file: PEM public key block is missing")
    start, end = lines.index(_BEGIN), lines.index(_END)
    if end <= start + 1:
        raise CAInfoError("CA file: PEM public key block is empty or malformed")
    pem = "\n".join(lines[start:end + 1]) + "\n"
    return CAInfo(p=p, alpha=alpha, public_key_pem=pem.encode("ascii"))


def check_p_for_groups(p):
    """p must satisfy 2,054,847,098 < p < 2^32 so 4-byte groups work."""
    if not P_MIN_EXCLUSIVE < p < P_MAX_EXCLUSIVE:
        raise CAInfoError(
            f"p = {p} is unsuitable for 4-byte groups: it must be greater than "
            f"{P_MIN_EXCLUSIVE} and less than {P_MAX_EXCLUSIVE}")
