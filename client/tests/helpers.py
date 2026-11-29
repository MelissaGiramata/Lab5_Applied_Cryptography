"""Test helpers: sys.path setup, test-only decryption, private key loader."""

import base64
import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
CLIENT_DIR = os.path.dirname(TESTS_DIR)
APP_DIR = os.path.join(CLIENT_DIR, "app")
CA_FILE = os.path.join(APP_DIR, "Pre_installed_CA_information.txt")
TEST_CERT_FILE = os.path.join(TESTS_DIR, "test_cert_mperkin2.cert")

if APP_DIR not in sys.path:
    sys.path.insert(0, APP_DIR)


def load_private_key():
    """Return the private key a (int) from the file named by CRYPTO_PRIVATE_KEY_FILE,
    or None if the variable is not set. The key is never printed or logged."""
    path = os.environ.get("CRYPTO_PRIVATE_KEY_FILE")
    if not path:
        return None
    with open(path, "r", encoding="ascii") as f:
        return int(f.read().strip())


def decrypt_lines(lines, a, p):
    """Test-only decryption (R48). lines: list of 12-char Base64 strings."""
    out = []
    for line in lines:
        raw = base64.b64decode(line, validate=True)
        assert len(raw) == 8
        sigma = int.from_bytes(raw[:4], "big")
        y2 = int.from_bytes(raw[4:], "big")
        delta = pow(sigma, a, p)
        x = (pow(delta, -1, p) * y2) % p
        out.append(x.to_bytes(4, "big").decode("ascii"))
    return "".join(out)
