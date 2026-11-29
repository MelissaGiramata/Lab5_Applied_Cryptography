## Overview
The project will implement a Python client that retrieves and validates a user's public-key certificate from the course crypto cloud server. After validating the certificate using the Certificate Authority's pre-installed RSA public key, the program will generate a random 256-bit AES key and encrypt its Base64 representation using the recipient's certified El Gamal public key.

The encrypted AES key will be processed in 4-byte groups and saved in the exact text-file format required by the crypto message specification (crypto_message_spec_v3, located at client/app/crypto_message_spec_v3.md). Only the recipient who possesses the corresponding El Gamal private key should be able to recover the AES key.

## Technology
T1. Python 3.10 or newer.
T2. The `cryptography` package is used for RSA-PSS verification. All other code uses the standard library (tkinter, socket, json, base64, struct, secrets/os, unittest).
T3. Tests use `unittest` (no pytest).

## Project Requirements

### Interface
1. The program shall be written in Python, with a tkinter window.
2. The window shall contain: Server IP, Port, my username, the recipient's Andrew ID, a "Fetch & verify certificate" button, an "Encrypt AES key" button, and a status line.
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
39. The encrypted output shall be saved as client/results/aes_key_for_<recipient>.elgamal.txt, and the downloaded certificate as client/results/<recipient>.cert (saved byte for byte, unchanged).
40. The certificate shall be written to disk only after it has passed the signature verification and all checks in requirement 17. Nothing shall be saved for an unverified certificate.
41. The client/results/ folder shall be created if it does not exist. If any target file already exists, the program shall ask the user before overwriting it; if the user declines, nothing shall be written.
    The AES-key file (aes_key_for_<recipient>.txt) and the El Gamal file (aes_key_for_<recipient>.elgamal.txt) shall be written together or not at all: if the user declines to overwrite either one, neither is written, and if writing one fails, the other shall not be left behind.
42. Output files shall be written in binary mode so that CRLF line endings are not altered.

### Messages and safety
43. The program shall display a clear success message after creating the AES-key file and the El Gamal-encrypted output file.
44. The program shall provide clear error messages for invalid keys, malformed certificate data, signature-verification failures, failed certificate checks, file-access problems, unsuitable p, and encryption failures.
45. The program shall follow the additional communication and file-format instructions contained in crypto_message_spec_v3.
46. The program shall never need, display, transmit, or include the recipient's private El Gamal key, because encryption requires only the recipient's certified public key.
47. The completed encrypted file shall be decryptable only by the intended recipient, using the private El Gamal exponent corresponding to the public key in the validated certificate.

### Decryption (used for testing only)
48. To check the encryption, a test-only decryption function shall reverse each line:
    - Base64-decode the line into 8 bytes; the first 4 are sigma and the last 4 are y_2 (big-endian).
    - Compute delta = sigma^a mod p, where a is the private key.
    - Compute delta^-1 mod p (extended Euclidean algorithm or Fermat's little theorem).
    - Compute x = delta^-1 * y_2 mod p, and convert x back into 4 ASCII characters (big-endian).
    - Join the 11 groups to recover the 44-character Base64 AES key.
49. The private key a used in tests shall be read from the file whose PATH is given in the environment variable CRYPTO_PRIVATE_KEY_FILE. The file lives outside the repository and contains a single decimal integer (surrounding whitespace allowed). The key shall never be committed, printed, or logged. If the variable is not set, tests that need the key (the self round trip, test 52) shall be skipped with a clear message, not failed.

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
