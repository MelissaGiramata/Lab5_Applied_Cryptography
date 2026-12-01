## Overview
The project will implement a Python client that retrieves and validates a user's public-key certificate from the course crypto cloud server. After validating the certificate using the Certificate Authority's pre-installed RSA public key, the program will generate a random 256-bit AES key and encrypt its Base64 representation using the recipient's certified El Gamal public key.

The encrypted AES key will be processed in 4-byte groups and saved in the exact text-file format required by the crypto message specification (crypto_message_spec_v3, located at client/app/crypto_message_spec_v3.md). Only the recipient who possesses the corresponding El Gamal private key should be able to recover the AES key.

Two further parts close the loop:

Both are done in a **separate exchange window** (`client/app/exchange_main.py`), a second program that never talks to the server:

- **Part A2 (encrypt a file):** the user picks the AES key file saved earlier for a recipient and a file of their choice, and the file is encrypted with that same AES key using AES-256-GCM in the file format of crypto_message_spec_v3 section 5 (`12-byte nonce | ciphertext | 16-byte tag`, no AAD).
- **Part B (decrypt received files):** the user gives an El Gamal-encrypted key file and an AES-GCM encrypted file that someone sent to me, plus my private key (as a file or pasted into a masked field). The program recovers the AES key and decrypts the file.

Only the exchange window (and the tests) ever read a private key. The main El Gamal program never does (requirements 46 and 62).

## Technology
T1. Python 3.10 or newer.
T2. The `cryptography` package is used for RSA-PSS verification and for AES-256-GCM (`AESGCM`). All other code uses the standard library (tkinter, socket, json, base64, struct, secrets/os, argparse or sys, tempfile, subprocess (tests only), unittest). The El Gamal mathematics stays plain Python integers.
T3. Tests use `unittest` (no pytest).

## Project Requirements

### Interface
1. The program shall be written in Python, with a tkinter window.
2. The window shall contain: Server IP, Port, my username, the recipient's Andrew ID, a "Fetch & verify certificate" button, an "Encrypt AES key" button, and a status line. (File encryption and decryption are in the separate exchange window, requirements 62-81.)
3. The "Encrypt AES key" button shall work only after a certificate has been fetched and successfully verified. If the Server IP, Port, my username or the recipient's Andrew ID is edited after a successful verification, the verification shall be discarded and the "Encrypt AES key" button disabled until the certificate is fetched and verified again.
4. The username and server IP shall be typed into the window and never stored in the repository.
5. All network communication shall run on a worker thread, never on the UI thread, so the window does not freeze. Sockets shall use a 30-second timeout.
6. The port field shall default to 8080 and shall accept only integers 1–65535. The recipient's Andrew ID shall be checked locally before any request: 1–32 characters from A-Z a-z 0-9 _ - (no dot), case-sensitive. My username shall be checked locally as 1–32 characters from A-Z a-z 0-9 _ . - (case-sensitive).

### Reading the CA information
7. The program shall read the following from the file client/app/Pre_installed_CA_information.txt:
   - the prime modulus p, from the line `p = <integer>`;
   - the primitive element α, from the line `alpha = <integer>`;
   - the Certificate Authority's public RSA key, the PEM block from `-----BEGIN PUBLIC KEY-----` to `-----END PUBLIC KEY-----` (following the line `CA public RSA key =`).
   The file's introductory text and blank lines shall be ignored. If any of the three items is missing or malformed, the program shall stop with an error.
8. Before any encryption, the program shall check that p is suitable for 4-byte groups:
    - p must be greater than 2,054,847,098 (the value of the largest possible 4-character group, "zzzz"), so every message value x is less than p;
    - p must be less than 4,294,967,296 (2^32), so sigma and y_2 always fit in 4 bytes.
   If either check fails, the program shall stop with an error.

### Fetching and verifying the certificate
9. The program shall connect to the course crypto cloud server and request the certificate for the entered Andrew ID using the `get_certificate` request in crypto_message_spec_v3 (header fields `type`, `username`, `cert_username`, `payload_len`; 4-byte big-endian header length; all reads loop until the exact byte count is received).
10. The program shall detect and report these cases separately:
    - The Andrew ID fails the local check in requirement 6.
    - The server replies with the error detail exactly "no certificate for that user", which shall be shown as "no certificate for that user" and not as a program failure.
    - The server replies with any other `error` (generic "error processing request"), which shall be shown as "server rejected the request (cause unknown)", since the server gives no reason.
    - The crypto server cannot be reached, or the connection times out or closes early.
    - The server returns an incomplete or incorrectly formatted certificate.
11. The program shall handle the certificate as raw bytes (binary mode) and never convert its line endings, so the signed bytes are exactly as the CA signed them.
12. The program shall check that the certificate has the format in crypto_message_spec_v3 section 13.1: exactly six lines, each ending in CRLF (including the last), ASCII only, no blank lines, and line 5 exactly 40 hyphens.
13. The program shall treat lines 1 through 5 of the certificate as the signed certificate content. Each of these lines, including the divider line, ends with the Windows CRLF sequence (\r\n), and the CRLFs are part of the signed bytes.
14. The program shall extract the Certificate Authority's signature from line 6 (strict standard Base64 with padding; 256 bytes after decoding) as defined in crypto_message_spec_v3.
15. The program shall verify the certificate signature using the CA's public RSA key and the following settings:
    - RSA-PSS padding
    - SHA-256 hashing
    - MGF1 using SHA-256
    - A salt length of 32 bytes
16. The program shall stop and display an error if the certificate signature is invalid, and shall never use a public key from an unverified certificate.
17. After the signature verifies, and in this order, the program shall also check (crypto_message_spec_v3 section 13.3):
    a. the `username` line equals the Andrew ID that was requested;
    b. `p` and `alpha` in the certificate equal the values read from the CA file (requirement 7);
    c. the public key β is an integer from 1 to p − 1.
    If any check fails, the program shall reject the certificate with an error that names the failed check.
18. The program shall display a confirmation only when the signature and all checks in requirement 17 have passed.
19. After successful validation, the program shall extract the recipient's El Gamal public key β from line 4 of the certificate (`user public key = <integer>`). The values p and α used for encryption are those of the CA file, which requirement 17b has shown to be equal to the certificate's.

### Generating the AES key
20. The program shall generate a cryptographically secure random 256-bit AES key of exactly 32 bytes using local randomness (for example os.urandom(32)). The server's `get_key` command is not used.
21. The program shall convert the AES key into standard Base64 text (not URL-safe), which is always exactly 44 characters, ending in one "=".
22. The program shall save the Base64-encoded AES key in client/results/aes_key_for_<recipient>.txt so that it can be used or tested later.

### El Gamal encryption
23. The program shall encrypt the 44-character Base64 representation of the AES key using the recipient's El Gamal public key β.
24. The program shall divide the Base64 AES-key text into 11 consecutive groups of 4 characters each.
25. Each 4-character group shall be converted into its 4 ASCII bytes, which are interpreted as a 32-bit unsigned integer x in big-endian order (for example, "/Fz7" = bytes 2F 46 7A 37 = 0x2F467A37 = 793,147,959).
26. For every 4-byte group, the program shall generate a new cryptographically secure random El Gamal exponent b.
27. The random exponent b shall be selected uniformly from floor(0.10·p) to ceil(0.90·p), inclusive, computed with integer arithmetic only (the same rule the CA used for private keys). This range excludes b = 1 and b = p − 1, which would make the encryption trivially reversible (b = p − 1 gives sigma = delta = 1, so y_2 = x).
28. For each group, the program shall calculate:
    sigma = alpha^b mod p
29. For each group, the program shall calculate the shared secret:
    delta = beta^b mod p
30. For each group, the program shall calculate the encrypted message value:
    y_2 = delta * x mod p
31. The El Gamal encrypted pair for each group shall be:
    (y_1, y_2) = (sigma, delta * x mod p)
32. A different random value of b shall be generated for every group, so that encrypting the same value more than once does not produce the same ciphertext (b acts as a nonce).
33. The values sigma and y_2 shall each be represented as 4-byte, big-endian unsigned integers.
34. For each encrypted group, the program shall combine the bytes in the following order:
    4 bytes of sigma || 4 bytes of y_2
35. The resulting 8-byte value for each group shall be encoded with standard Base64, giving exactly 12 characters.
36. The encrypted output file shall contain exactly 11 lines, one for each group, in the same order as the original 4-character groups.
37. Every line in the encrypted output file, including the final line, shall end with the Windows CRLF sequence (\r\n).
38. The encrypted output file shall contain no headings, labels, blank lines, comments, or other additional content.

### Saving files
39. The encrypted output shall be saved as client/results/aes_key_for_<recipient>.elgamal.txt, and the downloaded certificate as client/results/<recipient>.cert (saved byte for byte, unchanged). The separate exchange window adds client/results/<recipient>_<my-username>_<original filename>.enc (requirement 70) and the decrypted file in client/results/ (requirement 78).
40. The certificate shall be written to disk only after it has passed the signature verification and all checks in requirement 17. Nothing shall be saved for an unverified certificate.
41. The client/results/ folder shall be created if it does not exist. If any target file already exists, the program shall ask the user before overwriting it; if the user declines, nothing shall be written.
    The AES-key file (aes_key_for_<recipient>.txt) and the El Gamal file (aes_key_for_<recipient>.elgamal.txt) shall be written together or not at all: if the user declines to overwrite either one, neither is written, and if writing one fails, the other shall not be left behind.
42. Output files shall be written in binary mode so that CRLF line endings are not altered.

### Messages and safety
43. The program shall display a clear success message after creating the AES-key file and the El Gamal-encrypted output file.
44. The program shall provide clear error messages for invalid keys, malformed certificate data, signature-verification failures, failed certificate checks, file-access problems, unsuitable p, and encryption failures.
45. The program shall follow the additional communication and file-format instructions contained in crypto_message_spec_v3.
46. The program shall never need, display, transmit, or include the recipient's private El Gamal key, because encryption requires only the recipient's certified public key. This applies to the main window and every module it uses. The only code that reads a private key is the separate exchange window of Part B and the tests (requirement 62).
47. The completed encrypted file shall be decryptable only by the intended recipient, using the private El Gamal exponent corresponding to the public key in the validated certificate.

### El Gamal decryption (shared code, used only by the exchange window and the tests)
48. El Gamal decryption shall be implemented once, in the module app/elgamal_decrypt.py, and reused by the exchange window and by the tests (tests/helpers.py imports it and no longer contains its own copy). It reverses each line:
    - Base64-decode the line into 8 bytes; the first 4 are sigma and the last 4 are y_2 (big-endian).
    - Compute delta = sigma^a mod p, where a is the private key.
    - Compute delta^-1 mod p (extended Euclidean algorithm or Fermat's little theorem).
    - Compute x = delta^-1 * y_2 mod p, and convert x back into 4 ASCII characters (big-endian).
    - Join the 11 groups to recover the 44-character Base64 AES key.
    The main window, main.py and every module they import shall not import this module (requirement 62).
49. The private key a is one decimal integer (surrounding whitespace allowed) with 1 <= a <= p - 1; parsing and this range check are one shared function. It is read from a file or pasted into the exchange window (requirements 72-74). The environment variable CRYPTO_PRIVATE_KEY_FILE holds the PATH of such a file, which lives outside the repository: the exchange window pre-fills its key file field with it (requirement 73), and the real-key tests read it. The key shall never be committed, printed, or logged. If the variable is not set, tests that need the key (the self round trip, test 52) shall be skipped with a clear message, not failed.

### Testing
50. All tests use `unittest` (standard library) plus `cryptography`.
51. Hand-checked example (tests the El Gamal maths functions directly, not the p check or the file workflow): with p = 23, alpha = 5, beta = 8, b = 3 and x = 10, the encryption gives sigma = 10 and y_2 = 14, and decryption with a = 6 returns 10.
52. Self round trip (needs CRYPTO_PRIVATE_KEY_FILE): encrypt a new AES key to my own certificate, decrypt it with my own private key, and get back exactly the same 44 characters. Before encrypting, the test shall check that alpha^a mod p equals the public key β on my verified certificate. If it does not, the test shall be skipped with the message "private key does not match my certificate".
53. Valid certificate (offline): the section 13.5 test certificate (501 bytes, CRLF after every line) verifies with the CA key and passes all checks in requirement 17 when requested as "mperkin2".
54. Tampered certificate (offline): a copy of the section 13.5 certificate with one character changed in lines 1–5 fails signature verification.
55. Certificate checks (offline): a validly signed certificate is rejected when the requested username differs, when p or alpha differs from the CA file, or when β is 0 or ≥ p. (Where no CA-signed certificate with these properties exists, the check functions are tested directly.)
56. Output format: the encrypted file has exactly 11 lines, each ending in CRLF, and each line decodes to exactly 8 bytes.
57. Fresh randomness: encrypting the same AES key twice produces different output files.
58. The p check (requirement 8) rejects a p that is too small or too large.
59. Primality of p: p is not tested for primality at run time, because it comes from the trusted CA file. One unittest shall check that 4294967291 is prime by trial division up to isqrt(p).
60. A local fake server on 127.0.0.1 may be used for automated tests only, covering: a `certificate_result` reply, the "no certificate for that user" error, a generic `error`, a truncated reply, and a timeout. It is not a substitute for the section 13.5 certificate or for manual tests against the real server.
61. Manual tests against the real server (not automated): fetch and verify mperkin2's certificate, fetch the user's own certificate, and request a user who has no certificate.

### Exchange window - Parts A2 and B (a separate program)
62. Parts A2 and B shall be a separate tkinter program: `client/app/exchange_main.py` (run with `python client/app/exchange_main.py`) opens the window in `client/app/exchange_gui.py`. It is independent of the main El Gamal program. The main program (main.py, gui.py and every module they import) shall not import the exchange modules, shall not import app/elgamal_decrypt.py, and shall not read CRYPTO_PRIVATE_KEY_FILE, so the main program still never uses a private key (requirement 46). The main window has no file-encryption button.
63. The exchange window shall never talk to the server: none of its modules imports `network` or `socket`. All its work is local.
64. The exchange program shall read p and alpha from client/app/Pre_installed_CA_information.txt with the existing CA-file reader (requirement 7), never from a hardcoded value, and apply the p check of requirement 8 before opening the window. If either fails, it shows the error and exits without opening the window.
65. The window shall have two sections: "Encrypt a file" (Part A2) and "Decrypt received files" (Part B), each with its own button and a shared status line. Work is local and quick, so it runs on the UI thread.

#### Part A2 - Encrypt a file with the AES key
66. The "Encrypt a file" section shall contain: the recipient's Andrew ID, my username, the AES key file (text field with a Browse button), the file to encrypt (text field with a Browse button), and an "Encrypt file" button. The recipient is checked with the rules of requirement 6 (no dots) and my username with the rules of requirement 6 (dots allowed). My username is typed into the window and never stored (requirement 4).
67. The AES key file field shall default to `client/results/aes_key_for_<recipient>.txt` and follow the recipient field while the user has not chosen a path of their own (with Browse or by typing into that field). The file's text, ignoring one optional trailing line ending, shall be exactly 44 characters of strict standard Base64 that decode to exactly 32 bytes. If the file is missing, unreadable or malformed, the program shows a clear error and encrypts nothing. The key is never displayed or logged.
68. The file to encrypt is read in binary mode as a whole. An empty file is allowed. A file larger than 64 MiB (67,108,864 bytes) is refused with a clear message.
69. The file shall be encrypted with AES-256-GCM in the format of crypto_message_spec_v3 section 5: a fresh 12-byte random nonce (os.urandom(12), new for every file), then the ciphertext (same length as the plaintext), then the 16-byte tag; no associated data (AAD). The output is the plaintext size + 28 bytes. The same AES key is deliberately reused for every file sent to that recipient; only the nonce changes.
70. The output shall be saved as `client/results/<recipient>_<my-username>_<original filename>.enc`, where <original filename> is the base name of the chosen file without its folder. The final path shall be checked to lie inside client/results/. If the output already exists, the program asks before overwriting; if the user declines, nothing is written. The file is written in binary mode, to a temporary name first and then renamed. The original file is never modified or deleted.
71. The window shall show a clear success message with the output path (never the key) and a clear error for each failure: invalid recipient or username, key file missing or malformed, file unreadable, file too large, output not writable.

#### Part B - Decrypt received files
72. The "Decrypt received files" section shall contain: a private key file (text field with a Browse button), an optional masked field (`show="*"`) into which the private key can be pasted instead, the El Gamal-encrypted key file from the professor (text field with a Browse button), the encrypted file (text field with a Browse button), the output name, and a "Decrypt" button. If both a key file path and a pasted key are given, the file takes priority. If neither is given, the program shows a clear message.
73. If the environment variable CRYPTO_PRIVATE_KEY_FILE is set when the window opens, the private key file field shall be pre-filled with its value (a path, never the key). The masked field is never pre-filled.
74. Private key rules. The private key a (one decimal integer, surrounding whitespace allowed, range 1 <= a <= p - 1, one shared check) shall never be written to disk, printed, logged or shown, and no status message, error message or dialog shall contain it. It shall be read only when "Decrypt" is clicked. After every decryption attempt, successful or not, the program shall drop its references to the key and empty the masked field. When the window is closed it shall empty the masked field and drop the key as well. (Python cannot guarantee that the memory of an immutable integer or string is overwritten; the requirement is that no reference is kept and no copy is stored anywhere.)
75. The El Gamal key file shall be read in binary mode and parsed leniently about line endings, because a file received from the professor (for example through Google Drive) was not produced by this program. It shall accept CRLF, LF or a lone CR as line separators (even mixed), a missing line ending after the last line, a UTF-8 byte-order mark at the start, and spaces or tabs around a line. It shall then require exactly 11 non-empty lines (empty lines at the very end are ignored; an empty line between data lines is an error); each line strict standard Base64 that decodes to exactly 8 bytes (sigma || y_2, 4 bytes each, big-endian). Line endings carry no security meaning here, so they are never a reason to reject a key.
76. For each line the program shall compute delta = sigma^a mod p and x = delta^-1 * y_2 mod p, convert x to 4 bytes big-endian and join the 11 groups into the 44-character Base64 AES key (requirement 48). The text shall be strict standard Base64 that decodes to exactly 32 bytes; if a group is not 4 ASCII bytes, or the text is not valid Base64, or the length is not 32, the program stops with a clear message (the usual cause is a wrong private key or a damaged key file).
77. The program shall decrypt the encrypted file with AES-256-GCM in the section 5 format: nonce = first 12 bytes, tag = last 16 bytes, ciphertext = the bytes between, no AAD. A file shorter than 28 bytes, or larger than 64 MiB + 28 bytes, is rejected with a clear message. If GCM authentication fails the program says so (wrong key, or the file has been changed) and writes nothing.
78. The decrypted file shall be saved in client/results/. The output name field defaults to `<name of the encrypted file>.decrypted` and follows the encrypted-file field until the user edits it. The name shall be a plain file name (no folder, no `..`, not empty, no `:`). The file is written only after authentication succeeded, in binary mode, to a temporary name and then renamed. If the target exists, the program asks before overwriting; if the user declines, nothing is written.
79. The window shall give clear, separate messages at least for: no private key given, private key unreadable or invalid, wrong number of lines in the key file, an empty line inside the key file, bad Base64, wrong decoded length of a line, wrong AES key length, an encrypted file that is too short or too large, GCM authentication failure, unreadable files, and an unsafe or unwritable output name.
80. The window shall never show or log the private key, the 44-character text or the AES key, not even in error messages. A success message names only the output path and size.
81. Both directions shall use the shared modules: app/file_crypto.py (AES-GCM encrypt and decrypt, one format) and app/elgamal_decrypt.py (El Gamal decryption, key-file parsing, private-key parsing). The window contains no cryptography of its own, and a plain module (app/exchange_core.py) holds the logic so it can be tested without a window.

### Testing for Parts A2 and B
82. Spec test vector (offline): with the key, nonce and plaintext of crypto_message_spec_v3 section 9 (`hello world`, nonce 000102030405060708090a0b), the encryption equals the 39-byte encrypted file listed there, and decrypting it returns `hello world`. (A test-only function takes a fixed nonce; the public encrypt function always draws a fresh one.)
83. File encryption (offline): the output is plaintext size + 28 bytes; two encryptions of the same file differ (fresh nonce); an empty file round-trips; changing any single byte, using a wrong key, or truncating below 28 bytes makes decryption fail.
84. End to end (offline, no real private key needed): the test picks a random private key a in the valid range, computes beta = alpha^a mod p from the CA file's p and alpha, encrypts a fresh AES key to beta with the existing encryption, encrypts a file with it using the Part A2 function, and decrypts with the Part B function; the result equals the original file byte for byte. This is run on the plain functions and again through the window with stubbed dialogs, once with the private key given as a file and once pasted, using a temporary results folder.
85. Failure cases (offline), each checked for its message and for "nothing written": key file with 10 or 12 lines, an empty line between data lines, bad Base64, a line decoding to other than 8 bytes, a 44-character text that decodes to other than 32 bytes, a tampered encrypted file, a wrong private key, a file shorter than 28 bytes, no private key given, a private key file that is missing or not an integer or out of range, an output name containing a path separator or `..`, a malformed or missing AES key file, a file over the size cap, an invalid recipient or username.
86. Line-ending tolerance (offline): the same valid key file saved with CRLF, LF, lone CR, mixed endings, without a final line ending, with a UTF-8 BOM, with trailing blank lines and with padded lines, all decrypt to the same AES key.
87. Private key handling (offline, window tests): the key is taken from the file when both file and paste are given; the masked field has `show="*"`; the masked field is empty after a successful and after a failed decryption and after the window is closed; the window pre-fills the key file path from CRYPTO_PRIVATE_KEY_FILE and never pre-fills the masked field; the private key's decimal text, the 44-character text and the AES key's Base64 never appear in the status line, in any dialog text, or in any file under the results folder.
88. Dialogs and overwriting (offline, window tests): `tkinter.messagebox` and `tkinter.filedialog` are replaced by stubs, and any dialog function that the window is not expected to use makes the test fail, so no real dialog can open. An existing output file is kept when the user declines and replaced when the user agrees, for both sections.
89. Window behaviour (offline): the AES key file default follows the recipient until the user chooses a path; the output name default follows the encrypted file until the user edits it; the Browse buttons fill their fields; the output name for encryption is `<recipient>_<my-username>_<original filename>.enc`.
90. Import rules (offline, source check): the import closure of main.py and gui.py contains neither elgamal_decrypt nor any exchange module, and none of those source files mention CRYPTO_PRIVATE_KEY_FILE. The import closure of exchange_main.py contains neither `network` nor `socket`.
91. The existing El Gamal round-trip tests (requirements 51, 52) keep working, now calling the shared decryption through tests/helpers.py. The self round trip with the real key (needs CRYPTO_PRIVATE_KEY_FILE and CRYPTO_MY_CERT_FILE, same skip rules as requirement 52) is extended to push a file through Part A2 and Part B.
