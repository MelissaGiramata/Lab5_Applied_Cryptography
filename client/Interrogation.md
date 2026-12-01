# Interrogation

Questions asked about the design, each with a short summary of the answer.

## 1. In ElGamal, why did I choose b from floor(0.10·p) to ceil(0.90·p) instead of 1 to p−1? What do sigma, delta and y2 become if b = p − 1, and why does that expose the AES key?

The range is the rule the CA uses for private keys (R27). It keeps b away from values where the encryption does nothing.

If b = p − 1, Fermat's little theorem gives:

- sigma = α^(p−1) mod p = 1
- delta = β^(p−1) mod p = 1
- y2 = delta · x mod p = x (because x < p)

So the line is (1, x), and y2 is the plaintext. Anyone can decode each Base64 line, read the last 4 bytes as ASCII, join the 11 groups into the 44-character text, and decode it into the AES key. No private key is needed. Example with p = 23, α = 5, β = 8, x = 10, b = 22: the pair is (1, 10).

Values close to the ends are nearly as bad: b = 1 gives y2 = β·x, so x = y2·β⁻¹ with β public. b = p − 2 gives x = y2·β. A small b can be found by trying α^1, α^2, ... until it matches sigma. A random b over 1..p−1 hits p − 1 with probability about 2⁻³² per group, so the rule is a guarantee, not a fix for a likely problem. With p below 2³² the scheme is still toy-sized, since discrete logs are easy at this size.

## 2. If the CA's signature on a certificate verifies, why do I still need to check that the username matches the one I asked for? What substitution attack does this prevent?

The signature proves the CA signed these exact bytes and that the key belongs to the username written inside. It does not prove this is the certificate I asked for.

The connection is plain TCP with no TLS, so an attacker (or a faulty server) can answer a request for `mperkin2` with a different certificate the CA really signed, for example the attacker's own (`mallory`). The signature verifies, p and alpha match, and β is in range, so every other check passes. The program would encrypt the AES key to Mallory's public key and report success. Mallory could then decrypt it, and mperkin2 could not.

The username check comes after the signature (R17a), so the name is authenticated: changing line 3 breaks the signature. It does not cover a dishonest CA.

## 3. Why does reading the certificate in text mode break the RSA-PSS signature check? Why is it fine for my decrypt window to accept LF-only key files, while the files I write must be CRLF?

The CA signed raw bytes, including the CRLF after each of lines 1–5 (R13). Text mode on Windows turns every `\r\n` into `\n`, so the program hashes different bytes. SHA-256 of different bytes is different, and the verification fails on a genuine certificate. Writing in text mode could also corrupt a stored file. Hence binary mode everywhere (R11, R42).

The El Gamal key file is not signed. Its line ending is only a separator and carries no information: each line still decodes to the same 8 bytes. The integrity comes from the strict checks (exactly 11 non-empty lines, each strict Base64 for 8 bytes) and the AES-GCM tag, which fails if the recovered key is wrong. So accepting LF, CR, a BOM or padding cannot let a wrong key through, and it avoids rejecting the professor's file after Google Drive changed its line endings (R75).

The files I write stay CRLF because the spec and R36–38 define that format and other clients may expect it exactly. Be strict in what you send, tolerant in what you receive.

## 4. Why does the exchange window run separately from the main app, and what does "cleared" really mean for a private key held in a Python integer?

**Separation (R46, R62, R63).** The main app never needs a private key, because encryption uses only the public key. Keeping the exchange window as a separate program means:

- the key exists only in the process that needs it, during a Decrypt click;
- the main app, which parses replies from an untrusted server, never holds a key;
- the exchange window imports no `network` or `socket`, so it has no code path to send the key anywhere;
- `test_no_private_key_in_app.py` checks both rules from the import closures.

**"Cleared".** Python integers and strings are immutable, so their memory cannot be overwritten on demand. Cleared means:

- the masked field is emptied;
- the references are dropped (`del`, locals going out of scope);
- the key is never written, printed or logged.

It does not mean the memory is zeroed. Copies remain outside the program's control: Tcl's own copy of the pasted text, the clipboard (and Windows clipboard history), temporary objects from `get`, `int` and `pow`, and the page file or a crash dump.

This protects against casual exposure (the key staying in the window, in a log, a status message or a file), not against an attacker who can read the process's memory. A key file is safer than pasting, because the key never passes through the clipboard or the on-screen field.
