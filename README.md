# Lab4_Applied_Cryptography

A Python client that fetches a classmate's certificate from the course crypto server, verifies it with the CA's RSA key, then encrypts a fresh random AES key with the recipient's El Gamal public key.

## Where to find things

| What | Where |
|---|---|
| Requirements | `client/Requirements_v2.md` (v1 kept for history) |
| Design | `client/Design.md` |
| Server message format | `client/app/crypto_message_spec_v3.md` |
| CA information (p, alpha, RSA public key) | `client/app/Pre_installed_CA_information.txt` |
| Program code | `client/app/` (`main.py` starts it) |
| Tests | `client/tests/` |
| Output files | `client/results/` |

## Run the client

Needs Python 3.10+ and the `cryptography` package (`pip install cryptography`).

```
python client/app/main.py
```

Type the server IP, port (default 8080), your username and the recipient's Andrew ID, click **Fetch & verify certificate**, then **Encrypt AES key**. The files are saved in `client/results/`.

## Run the tests

```
cd client
python -m unittest discover tests
```

The self round-trip test is skipped unless `CRYPTO_PRIVATE_KEY_FILE` (path to a file holding your private key as one decimal integer) and `CRYPTO_MY_CERT_FILE` (path to your own certificate file) are set. Neither file belongs in the repository.

## Note on committed results

The AES key committed in `client/results/` is a single-use test key.
