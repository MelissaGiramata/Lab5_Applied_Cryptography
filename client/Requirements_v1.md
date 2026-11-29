## Overview
The project will implement a Python client that retrieves and validates a user's public-key certificate from the course crypto cloud server. After validating the certificate using the Certificate Authority's pre-installed RSA public key, the program will generate a random 256-bit AES key and encrypt its Base64 representation using the recipient's certified El Gamal public key.

The encrypted AES key will be processed in 4-byte groups and saved in the exact text-file format required by the crypto message specification (crypto_message_spec_v3). Only the recipient who possesses the corresponding El Gamal private key should be able to recover the AES key.

## Project Requirements

### Interface
1. The program shall be written in Python, with a tkinter window.
2. The window shall contain: Server IP, Port, my username, the recipient's Andrew ID, a "Fetch & verify certificate" button, an "Encrypt AES key" button, and a status line.
3. The "Encrypt AES key" button shall work only after a certificate has been fetched and successfully verified.
4. The username and server IP shall be typed into the window and never stored in the repository.

### Reading the CA information
5. The program shall read the following from the file Pre_installed_CA_information.txt: the prime modulus p, the primitive element α, and the Certificate Authority's public RSA key.
6. Before any encryption, the program shall check that p is suitable for 4-byte groups:
    - p must be greater than 2,054,847,098 (the value of the largest possible 4-character group, "zzzz"), so every message value x is less than p;
    - p must be less than 4,294,967,296 (2^32), so sigma and y_2 always fit in 4 bytes.
   If either check fails, the program shall stop with an error.

### Fetching and verifying the certificate
7. The program shall connect to the course crypto cloud server and request the certificate for the entered Andrew ID, following the request format in crypto_message_spec_v3.
8. The program shall detect and report cases where:
   - The Andrew ID is invalid.
   - The certificate cannot be found.
   - The crypto server cannot be reached.
   - The server returns an incomplete or incorrectly formatted certificate.
9. The program shall handle the certificate as raw bytes (binary mode) and never convert its line endings, so the signed bytes are exactly as the CA signed them.
10. The program shall treat lines 1 through 5 of the certificate as the signed certificate content. Each of these lines, including the divider line, ends with the Windows CRLF line-ending sequence (\r\n), and the CRLFs are part of the signed bytes.
11. The program shall extract the Certificate Authority's signature from the signature line of the certificate and decode it as defined in crypto_message_spec_v3.
12. The program shall verify the certificate signature using the CA's public RSA key and the following settings:
    - RSA-PSS padding
    - SHA-256 hashing
    - MGF1 using SHA-256
    - A salt length of 32 bytes
13. The program shall stop and display an error if the certificate signature is invalid, and shall never use a public key from an unverified certificate.
14. The program shall display a confirmation when the certificate has been successfully validated.
15. After successful validation, the program shall extract the recipient's El Gamal public key β from the certificate, in the line and format defined in crypto_message_spec_v3. The values p and α are taken from the CA file (requirement 5).

### Generating the AES key
16. The program shall generate a cryptographically secure random 256-bit AES key of exactly 32 bytes (for example with os.urandom(32)).
17. The program shall convert the AES key into standard Base64 text (not URL-safe), which is always exactly 44 characters, ending in one "=".
18. The program shall save the Base64-encoded AES key in client/results/aes_key_for_<recipient>.txt so that it can be used or tested later.

### El Gamal encryption
19. The program shall encrypt the 44-character Base64 representation of the AES key using the recipient's El Gamal public key β.
20. The program shall divide the Base64 AES-key text into 11 consecutive groups of 4 characters each.
21. Each 4-character group shall be converted into its 4 ASCII bytes, which are interpreted as a 32-bit unsigned integer x in big-endian order (for example, "/Fz7" = bytes 2F 46 7A 37 = 0x2F467A37 = 793,147,959).
22. For every 4-byte group, the program shall generate a new cryptographically secure random El Gamal exponent b.
23. The random exponent b shall be selected uniformly from floor(0.10·p) to ceil(0.90·p), inclusive, computed with integer arithmetic only (the same rule the CA used for private keys). This range excludes b = 1 and b = p − 1, which would make the encryption trivially reversible (b = p − 1 gives sigma = delta = 1, so y_2 = x).
24. For each group, the program shall calculate:
    sigma = alpha^b mod p
25. For each group, the program shall calculate the shared secret:
    delta = beta^b mod p
26. For each group, the program shall calculate the encrypted message value:
    y_2 = delta * x mod p
27. The El Gamal encrypted pair for each group shall be:
    (y_1, y_2) = (sigma, delta * x mod p)
28. A different random value of b shall be generated for every group, so that encrypting the same value more than once does not produce the same ciphertext (b acts as a nonce).
29. The values sigma and y_2 shall each be represented as 4-byte, big-endian unsigned integers.
30. For each encrypted group, the program shall combine the bytes in the following order:
    4 bytes of sigma || 4 bytes of y_2
31. The resulting 8-byte value for each group shall be encoded with standard Base64, giving exactly 12 characters.
32. The encrypted output file shall contain exactly 11 lines, one for each group, in the same order as the original 4-character groups.
33. Every line in the encrypted output file, including the final line, shall end with the Windows CRLF sequence (\r\n).
34. The encrypted output file shall contain no headings, labels, blank lines, comments, or other additional content.
35. The encrypted output shall be saved as client/results/aes_key_for_<recipient>.elgamal.txt, and the downloaded certificate as client/results/<recipient>.cert (saved byte for byte, unchanged).

### Messages and safety
36. The program shall display a clear success message after creating the AES-key file and the El Gamal-encrypted output file.
37. The program shall provide clear error messages for invalid keys, malformed certificate data, signature-verification failures, file-access problems, unsuitable p, and encryption failures.
38. The program shall follow the additional communication and file-format instructions contained in crypto_message_spec_v3.
39. The program shall never need, display, transmit, or include the recipient's private El Gamal key, because encryption requires only the recipient's certified public key.
40. The completed encrypted file shall be decryptable only by the intended recipient, using the private El Gamal exponent corresponding to the public key in the validated certificate.

### Decryption (used for testing only)
41. To check the encryption, a test-only decryption function shall reverse each line:
    - Base64-decode the line into 8 bytes; the first 4 are sigma and the last 4 are y_2 (big-endian).
    - Compute delta = sigma^a mod p, where a is the private key.
    - Compute delta^-1 mod p (extended Euclidean algorithm or Fermat's little theorem).
    - Compute x = delta^-1 * y_2 mod p, and convert x back into 4 ASCII characters (big-endian).
    - Join the 11 groups to recover the 44-character Base64 AES key.
42. The private key a used in tests shall be read from a file outside the repository (or an environment variable) and never committed, printed, or logged.

### Testing
43. Hand-checked example: with p = 23, alpha = 5, beta = 8, b = 3 and x = 10, the encryption gives sigma = 10 and y_2 = 14, and decryption with a = 6 returns 10.
44. Self round trip: encrypt a new AES key to my own certificate, decrypt it with my own private key, and get back exactly the same 44 characters.
45. Tampered certificate: changing one byte of a valid certificate makes signature verification fail.
46. Output format: the encrypted file has exactly 11 lines, each ending in CRLF, and each line decodes to exactly 8 bytes.
47. Fresh randomness: encrypting the same AES key twice produces different output files.
48. The p check (requirement 6) rejects a p that is too small or too large.