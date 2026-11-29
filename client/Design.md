# Design

This document says how the program in Requirements_v2.md is organised. Requirement numbers like (R17) point to Requirements_v2.md. Server message details are in app/crypto_message_spec_v3.md ("spec"). There is no code yet.

## 1. What the program does, in one minute

1. The user types the server IP, port, their own username and the recipient's Andrew ID.
2. **Fetch & verify certificate:** the program asks the server for the recipient's certificate and checks it with the CA's public key.
3. **Encrypt AES key:** the program makes a random AES key, turns it into 44 Base64 characters, and encrypts it with the recipient's El Gamal public key, 4 characters at a time.
4. The program saves three files in `results/`: the certificate, the plain AES key, and the El Gamal-encrypted key.

## 2. Libraries

Only two sources are allowed (R-T1, T2):

| Source | Used for |
|---|---|
| Python standard library | `tkinter` (window), `socket`, `struct`, `json` (network), `base64`, `os`/`secrets` (random numbers), `threading`, `queue`, `math.isqrt`, `unittest` (tests) |
| `cryptography` package | Only RSA-PSS signature checking and loading the CA's PEM public key |

The El Gamal maths uses plain Python integers and `pow(base, exponent, p)`. No other packages (no pytest, no requests).

## 3. Folder layout

```
client/
  Requirements_v1.md
  Requirements_v2.md
  Design.md
  app/
    crypto_message_spec_v3.md
    Pre_installed_CA_information.txt
    main.py
    gui.py
    validation.py
    ca_info.py
    network.py
    certificate.py
    aes_key.py
    elgamal.py
    results_store.py
    errors.py             (all exception classes)
  tests/
    test_elgamal.py
    test_ca_info.py
    test_certificate.py
    test_network.py
    test_aes_key.py
    test_results_store.py
    test_round_trip.py
    fake_server.py        (local fake server, automated tests only)
    helpers.py            (test-only decryption + private key loader)
    test_cert_mperkin2.cert   (the spec's section 13.5 test certificate, 501 bytes)
  results/                (created when needed; output files only)
```

`results/` holds `<recipient>.cert`, `aes_key_for_<recipient>.txt` and `aes_key_for_<recipient>.elgamal.txt`. Tests that need a certificate use the spec's section 13.5 test certificate, kept as the data file `tests/test_cert_mperkin2.cert`. It is the certificate text from the spec with CRLF after every line (501 bytes), and it is always read and copied in binary mode.

## 4. Modules (in `app/`)

Rule of thumb: only `gui.py` touches the window, only `network.py` touches the network, only `results_store.py` touches `results/`. The others are plain functions that take values and return values, so they are easy to test.

All "error" outcomes below are raised as small exception classes carrying a clear message for the status line (R44). They all live in one file, `errors.py`, and all inherit from one base class, `ClientError`: `ValidationError`, `CAInfoError`, `NetworkError`, `CertificateError`, `StoreError` and `EncryptionError`. The window catches `ClientError` and shows `str(error)`, so every module only has to raise the right class with a readable message.

### 4.1 validation.py - check what the user typed (R6)

| Function | Input | Output |
|---|---|---|
| `check_port(text)` | port text | integer 1-65535, or error |
| `check_my_username(text)` | text | the text if it is 1-32 chars from `A-Z a-z 0-9 _ . -`, else error (dots allowed) |
| `check_recipient(text)` | text | the text if it is 1-32 chars from `A-Z a-z 0-9 _ -`, else error (**no dots**) |

### 4.2 ca_info.py - read the CA file (R7, R8)

| Function | Input | Output |
|---|---|---|
| `load_ca_info(path)` | path to `Pre_installed_CA_information.txt` | `CAInfo` with `p` (int), `alpha` (int), `public_key_pem` (bytes) |
| `check_p_for_groups(p)` | p | nothing if `2,054,847,098 < p < 2^32`, else error |

**p and alpha are never hardcoded in `app/`.** They are always parsed from the CA file; every other module receives them as arguments.

How the file is read: ignore the intro text; find the line `p = <integer>`, the line `alpha = <integer>`, and the block from `-----BEGIN PUBLIC KEY-----` to `-----END PUBLIC KEY-----`. If any is missing or not valid, stop with an error. `check_p_for_groups` is called before any encryption. p is not tested for primality at run time (R59).

### 4.3 network.py - talk to the server (R9, R10)

| Function | Input | Output |
|---|---|---|
| `recv_exact(sock, n)` | socket, byte count | exactly n bytes (loops until done; error if the connection closes early) |
| `exchange(host, port, header, payload=b"")` | server, header dict | `(reply_header, payload_bytes)` |
| `get_certificate(host, port, my_username, recipient)` | as named | the certificate as raw bytes |

Each request uses one connection, a 30-second timeout, and the spec's framing: 4-byte big-endian header length, JSON header, optional payload. The header holds `type`, `username`, `cert_username`, `payload_len`.

`get_certificate` turns replies into outcomes:

| Server reply | Result shown to the user |
|---|---|
| `certificate_result` | returns the payload bytes |
| `error` with detail exactly `no certificate for that user` | "no certificate for that user" (not a crash) |
| any other `error` | "server rejected the request (cause unknown)" |
| cannot connect / timeout / closed early | "cannot reach the crypto server" (or timeout message) |
| reply is not valid framing/JSON, or an unexpected `type` | "invalid reply from server" |

**Reply limits.** A malformed or hostile server must not make the client read forever or allocate huge buffers, so `exchange` rejects, with "invalid reply from server":
- a reply header length of 0 or more than 64 KiB (65,536 bytes);
- a `payload_len` that is not a whole number, is negative, or is more than 1 MiB (1,048,576 bytes, the spec's payload limit);
- a header that is not a JSON object.

An empty certificate payload is also rejected. The request header is checked the other way: it must be at most 1000 bytes (spec section 3).

The file never changes the bytes it receives (R11).

### 4.4 certificate.py - check a certificate (R11-R19)

| Function | Input | Output |
|---|---|---|
| `verify_certificate(cert_bytes, ca_info, requested_username)` | raw bytes, `CAInfo`, the Andrew ID that was requested | `VerifiedCertificate` with `username`, `beta` (int); error if any step fails |

Smaller helper functions (one per step, so each can be tested alone): `check_format`, `check_signature`, `check_username`, `check_p_alpha`, `check_beta_range`.

**Verification steps, in the spec's order (section 13.3).** Stop at the first one that fails, with a message naming it. Never use the public key before all five pass.

1. **Format.** The bytes are ASCII; they are exactly six lines, every line (including the last) ends in CRLF (`0D 0A`); no blank lines; line 5 is exactly 40 hyphens; lines 1-4 look like `prime number basis = <int>`, `primitive element = <int>`, `username = <name>`, `user public key = <int>`, where each integer is plain decimal digits with **no leading zeros** (`0` alone is allowed by the format; the later β range check rejects it) and no sign or spaces; line 6 is strict standard Base64 that decodes to 256 bytes.
2. **Signature.** The signed data is lines 1-5 **each with its CRLF**, as raw bytes (the signature line is not included). Verify the signature from line 6 with the CA public key using RSA-PSS, SHA-256, MGF1 with SHA-256, salt length 32. If it does not verify, reject.
3. **Username.** The `username` line equals the Andrew ID that was requested.
4. **p and alpha.** `p` and `alpha` in the certificate equal the values in the CA file.
5. **Beta range.** The public key β is an integer with `1 <= beta <= p - 1`.

Only then is β returned. The certificate bytes are only ever read, never rewritten.

### 4.5 aes_key.py - make the AES key (R20, R21)

| Function | Input | Output |
|---|---|---|
| `new_aes_key()` | nothing | 32 random bytes (from `os.urandom(32)`) |
| `to_base64_text(key)` | 32 bytes | 44-character standard Base64 text (ends in one `=`) |
| `split_groups(text)` | the 44-char text | list of 11 strings of 4 characters |
| `group_to_int(group)` | 4 characters | x: the 4 ASCII bytes read as a big-endian unsigned integer |

### 4.6 elgamal.py - the encryption maths (R23-R38)

The formulas are exactly the ones in the requirements. They are not changed here.

| Function | Input | Output |
|---|---|---|
| `random_b(p)` | p | secure random integer, uniform from `floor(0.10*p)` to `ceil(0.90*p)` inclusive, integer arithmetic only |
| `encrypt_line(x, alpha, beta, p)` | message value x, parameters (**no b**) | one 12-character Base64 text (draws a **new** b with `random_b`, computes the pair, packs it) |
| `encrypt_text(text44, alpha, beta, p)` | 44-char text and parameters | list of 11 lines (12 characters each, without CRLF) |
| `join_lines(lines)` | list of 11 lines | bytes: every line followed by CRLF |
| `_encrypt_with_b(x, alpha, beta, p, b)` | as above plus a fixed b | `(sigma, y2)` where `sigma = alpha^b mod p`, `delta = beta^b mod p`, `y2 = delta * x mod p`. **Private and test-only**: it exists so the hand example (p=23, alpha=5, beta=8, b=3, x=10 gives sigma=10, y2=14) can be tested. |

The public encrypt functions never take b: they always draw a fresh b for every group (R32). Nothing outside `elgamal.py` and the tests calls `_encrypt_with_b`.

### 4.7 results_store.py - write the files (R22, R39-R42)

| Function | Input | Output |
|---|---|---|
| `existing_targets(recipient)` | recipient | list of target files that already exist |
| `save_certificate(recipient, cert_bytes)` | name, raw bytes | writes `results/<recipient>.cert` byte for byte |
| `save_key_pair(recipient, aes_text, elgamal_bytes)` | name, 44-char text, ciphertext file bytes | writes the AES file and the `.elgamal.txt` file **together or not at all** |

Details:
- `results/` is created if missing. All files are written in binary mode so CRLF stays as is.
- `save_key_pair` writes both files to temporary names first, then renames both into place. If anything fails, the temporary files are deleted and no final file is left behind.
- Rollback when files already exist: before the final rename, each existing target is moved aside to a backup name. If a rename fails, the program removes any new final file, moves the backups back to their original names, deletes the temporary files, and raises a `StoreError` saying nothing was saved. Only after both new files are in place are the backups deleted. So a failure leaves either the old pair or no pair, never one new file and one old file.
- The recipient name is checked again with `check_recipient` inside this module, so a name such as `..` or one containing a path separator can never point outside `results/`.
- Asking before overwriting is the GUI's job: it calls `existing_targets`, asks the user, and calls a save function only if the answer is yes. If the user declines for either of the two key files, `save_key_pair` is not called, so neither is written.
- The certificate is saved only after `verify_certificate` has succeeded (R40).

### 4.8 gui.py - the window (R1-R6, R43-R44)

Contains the tkinter window: four input fields (server IP, port with default 8080, my username, recipient's Andrew ID), the two buttons, and the status line. It calls the other modules; it contains no cryptography. Details are in section 6.

### 4.9 main.py - start the program

Loads the CA file (`load_ca_info`), runs `check_p_for_groups`, and opens the window. If the CA file is bad or p is unsuitable, it shows the error and exits without opening the window.

## 5. Output file: the exact bytes of each El Gamal line (R33-R38)

One line per group, 11 lines, same order as the 4-character groups.

```
x   = 4 ASCII chars of the group, as a big-endian integer
sigma = alpha^b mod p       -> 4 bytes, big-endian, unsigned
y2    = delta * x mod p     -> 4 bytes, big-endian, unsigned
```

Raw block (8 bytes), then Base64, then CRLF:

```
byte index:   0   1   2   3 | 4   5   6   7
              [   sigma     ] [    y2      ]
              big-endian      big-endian
                    |
          standard Base64 (with "=" padding)
                    |
        12 text characters (the last one is "=")
                    |
              + 0D 0A (CRLF)
```

- Short numbers are padded with leading zero bytes to fill 4 bytes (for example sigma = 10 is `00 00 00 0A`).
- 8 bytes always give exactly 12 Base64 characters, ending with one `=`.
- Each line is therefore 12 + 2 = **14 bytes**, and the whole file is 11 x 14 = **154 bytes**.
- The final line also ends with CRLF. No headings, labels, blank lines or comments.

## 6. Worker thread and the window (R3, R5)

tkinter is not safe to change from another thread, so only the main (UI) thread touches the window. The worker thread only does the network work and puts results in a queue.

```
Button click (UI thread)
   -> check the inputs (validation.py)
   -> disable the buttons, show "Fetching..."
   -> start a worker thread -> network.get_certificate(...)
                             -> certificate.verify_certificate(...)
                             -> put ("ok", VerifiedCertificate + cert bytes)
                                or ("error", message) into a queue.Queue
UI thread: every 100 ms (root.after) looks at the queue
   -> ("ok", ...)    : save the certificate, show "Certificate verified", enable "Encrypt AES key"
   -> ("error", ...) : show the message in the status line
```

The worker never calls tkinter. The UI thread picks up results with `after`, which keeps the window responsive while the 30-second network timeout runs.

**When "Encrypt AES key" is enabled**

| Situation | "Encrypt AES key" |
|---|---|
| Program just started | disabled |
| A fetch is running | disabled |
| Fetch or verification failed | disabled |
| Certificate verified successfully | **enabled** |
| After verification, the user edits server IP, port, my username or recipient | **disabled again**, verification discarded, status asks to fetch again |
| The user clicks "Fetch & verify" again | disabled until the new check passes |

"Fetch & verify certificate" is disabled only while a fetch is running.

**Edits during a fetch.** The window keeps a counter that goes up every time an input is edited. Each fetch remembers the counter value it started with. When its result arrives, the UI thread compares the two. If they differ, the user edited something while the fetch was running, so the result is thrown away: nothing is saved, the certificate is not treated as verified, "Encrypt AES key" stays disabled, and the status line asks the user to fetch and verify again. This also means a result for old inputs can never enable encryption for new inputs.

**When the certificate file already exists.** After a successful verification the window checks `existing_targets` for `<recipient>.cert`. If the file exists, it asks the user whether to overwrite it.
- Yes: the certificate is written over the old file.
- No: the old file is kept and nothing is written. The certificate has still been verified in memory, so "Encrypt AES key" is enabled, and the status line says the existing file was kept.

This certificate prompt is separate from the key-file prompt below, because the certificate is saved right after verification, before any key exists.

**What "Encrypt AES key" does** (quick, local work, done on the UI thread):
1. Ask `existing_targets` about the two key files. If either exists, ask the user whether to overwrite **both**. If the user says no, stop with "nothing was written". Nothing is written, even if only one of the two files exists.
2. Make the AES key and its 44-char text; split it into 11 groups; encrypt with `beta` from the verified certificate and `p`, `alpha` from the CA file.
3. `save_key_pair`, then show the success message (R43). The message shows the file paths, never the key.

Errors from any step are shown in the status line (R44). The AES key, and any private key, is never shown or logged.

## 7. How the tests find the private key and when they skip (R49-R61)

- Tests are `unittest` files in `tests/`, run with `python -m unittest discover tests`.
- `helpers.py` has the test-only decryption function (R48) and `load_private_key()`.
- `load_private_key()` reads the **environment variable `CRYPTO_PRIVATE_KEY_FILE`**. Its value is the **path** of a file outside the repository that holds one decimal integer `a` (spaces and a final newline are allowed). The key itself is never printed or logged.
- The self round trip also needs **my own certificate**, because it encrypts to my own public key. Its path is read from a second environment variable, **`CRYPTO_MY_CERT_FILE`**. The file is the certificate downloaded from the server, and it is verified like any other certificate (its own username is taken from line 3) before it is used.
- GUI tests never open a real dialog. They replace `tkinter.messagebox` with a stub that records each yes/no prompt and returns a fixed answer. Any other dialog function makes the test fail instead of opening a window.

| Test | Needs the private key? | Skips when |
|---|---|---|
| Hand example p=23 (R51) | no | never |
| Section 13.5 certificate verifies; tampered copy fails (R53, R54) | no | never |
| Username / p-alpha / beta-range checks (R55) | no | never |
| Output format: 11 lines, CRLF, 8 bytes each (R56) | no | never |
| Fresh randomness (R57) | no | never |
| p check too small / too large (R58) | no | never |
| 4294967291 is prime by trial division up to `isqrt(p)` (R59) | no | never |
| Fake-server network cases (R60) | no | never |
| **Self round trip (R52)** | yes | `CRYPTO_PRIVATE_KEY_FILE` is not set: skip with a clear message (not a failure) |
| **Self round trip (R52)** | yes | `CRYPTO_MY_CERT_FILE` is not set, or the file does not exist: skip with a clear message (not a failure) |
| **Self round trip (R52)** | yes | the key does not match: if `alpha^a mod p` differs from the public key on my verified certificate, skip with "private key does not match my certificate" |

`fake_server.py` is a small local server on 127.0.0.1 used only by automated tests (never by the real program). It is a class used in a `with` block. It listens on a free port chosen by the operating system, reads one framed request per connection, records the request header, and sends back whatever bytes a test-supplied function returns. Two options change its behaviour: a delay before replying (for the timeout test) and a limit on how many bytes it sends before closing (for the truncated-reply test). The canned replies cover: a certificate, "no certificate for that user", a generic `error`, a truncated reply, a reply that is not valid JSON, an unexpected reply type, and a slow reply. The GUI tests also use it, with the section 13.5 certificate, to run the whole fetch, verify and encrypt flow through the real window. It does not replace the section 13.5 certificate check or the manual tests (R61) against the real server.

## 8. How the requirements map to the modules

| Requirements | Module |
|---|---|
| R1-R6 | gui.py, validation.py |
| R7-R8 | ca_info.py |
| R9-R10 | network.py |
| R11-R19 | certificate.py |
| R20-R22 | aes_key.py, results_store.py |
| R23-R38 | aes_key.py, elgamal.py |
| R39-R42 | results_store.py |
| R43-R47 | gui.py, error messages in every module |
| R48-R61 | tests/ |
