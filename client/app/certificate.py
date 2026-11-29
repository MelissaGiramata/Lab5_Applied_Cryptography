"""Verify a certificate from the crypto server (spec section 13.3).

Steps, in order; the first failure stops everything:
  1. format  2. signature  3. username  4. p and alpha  5. beta range
The public key is returned only after all five pass.
"""

import base64
import binascii
import re
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from errors import CertificateError

_DIVIDER = "-" * 40
_INT = r"(0|[1-9][0-9]*)"
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_LINE1 = re.compile(r"^prime number basis = " + _INT + "$")
_LINE2 = re.compile(r"^primitive element = " + _INT + "$")
_LINE3 = re.compile(r"^username = ([A-Za-z0-9_-]+)$")
_LINE4 = re.compile(r"^user public key = " + _INT + "$")


@dataclass(frozen=True)
class ParsedCertificate:
    p: int
    alpha: int
    username: str
    beta: int
    signed_bytes: bytes
    signature: bytes


@dataclass(frozen=True)
class VerifiedCertificate:
    username: str
    beta: int


def check_format(cert_bytes):
    """Step 1: the format of spec 13.1. Returns a ParsedCertificate."""
    try:
        text = cert_bytes.decode("ascii")
    except UnicodeDecodeError:
        raise CertificateError("certificate format: not ASCII text") from None
    if not text.endswith("\r\n"):
        raise CertificateError("certificate format: last line does not end with CRLF")
    lines = text.split("\r\n")
    if len(lines) != 7 or lines[6] != "":
        raise CertificateError("certificate format: must be exactly six CRLF-terminated lines")
    lines = lines[:6]
    if any(ln == "" for ln in lines) or any("\n" in ln or "\r" in ln for ln in lines):
        raise CertificateError("certificate format: blank line or stray line ending")
    if lines[4] != _DIVIDER:
        raise CertificateError("certificate format: line 5 must be exactly 40 hyphens")

    parsed = []
    for regex, name, ln in ((_LINE1, "line 1 (prime number basis)", lines[0]),
                            (_LINE2, "line 2 (primitive element)", lines[1]),
                            (_LINE3, "line 3 (username)", lines[2]),
                            (_LINE4, "line 4 (user public key)", lines[3])):
        m = regex.match(ln)
        if not m:
            raise CertificateError(f"certificate format: {name} is malformed")
        parsed.append(m.group(1))

    try:
        signature = base64.b64decode(lines[5], validate=True)
    except (binascii.Error, ValueError):
        raise CertificateError("certificate format: signature line is not valid Base64") from None
    if len(signature) != 256:
        raise CertificateError("certificate format: signature must decode to 256 bytes")

    signed = "".join(ln + "\r\n" for ln in lines[:5]).encode("ascii")
    return ParsedCertificate(p=int(parsed[0]), alpha=int(parsed[1]), username=parsed[2],
                             beta=int(parsed[3]), signed_bytes=signed, signature=signature)


def check_signature(parsed, ca_public_key_pem):
    """Step 2: RSA-PSS, SHA-256, MGF1(SHA-256), salt length 32."""
    try:
        key = serialization.load_pem_public_key(ca_public_key_pem)
    except (ValueError, TypeError) as exc:
        raise CertificateError(f"CA public key is invalid: {exc}") from None
    if not isinstance(key, rsa.RSAPublicKey):
        raise CertificateError("CA public key is not an RSA key")
    try:
        key.verify(parsed.signature, parsed.signed_bytes,
                   padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                   hashes.SHA256())
    except InvalidSignature:
        raise CertificateError("certificate signature is INVALID: certificate rejected") from None


def check_username(parsed, requested_username):
    """Step 3: the certificate names the user we asked for."""
    if parsed.username != requested_username:
        raise CertificateError(
            f"username check failed: certificate is for '{parsed.username}', "
            f"not '{requested_username}'")


def check_p_alpha(parsed, ca_p, ca_alpha):
    """Step 4: p and alpha equal the CA file values."""
    if parsed.p != ca_p or parsed.alpha != ca_alpha:
        raise CertificateError("p/alpha check failed: certificate values differ from the CA file")


def check_beta_range(beta, p):
    """Step 5: 1 <= beta <= p - 1."""
    if not 1 <= beta <= p - 1:
        raise CertificateError("public key check failed: beta must be from 1 to p - 1")


def verify_certificate(cert_bytes, ca_info, requested_username):
    """Run all five steps in order; return the verified username and beta."""
    parsed = check_format(cert_bytes)
    check_signature(parsed, ca_info.public_key_pem)
    check_username(parsed, requested_username)
    check_p_alpha(parsed, ca_info.p, ca_info.alpha)
    check_beta_range(parsed.beta, ca_info.p)
    return VerifiedCertificate(username=parsed.username, beta=parsed.beta)
