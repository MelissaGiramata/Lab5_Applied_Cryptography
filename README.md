# Applied Cryptography - Lab 5

A Python client for the course crypto server. It fetches a classmate's certificate, verifies it with the CA's RSA key, and encrypts a fresh random AES key with the recipient's El Gamal public key. A second window encrypts files with that AES key and decrypts files sent to me.

## Where to find things

| Folder / file | Contents |
|---|---|
| `client/app/` | Source code. `main.py` starts the El Gamal app, `exchange_main.py` starts the file exchange window. Also the server message format (`crypto_message_spec_v3.md`) and the CA information (`Pre_installed_CA_information.txt`). |
| `client/tests/` | `unittest` tests (all offline) and the test certificate. |
| `client/results/` | Output files: certificates, AES keys, El Gamal-encrypted keys, encrypted and decrypted files. |
| `client/Requirements_v1.md` | First version of the requirements (kept for history). |
| `client/Requirements_v2.md` | Current requirements. |
| `client/Design.md` | How the program is organised. |

## How to run

Needs Python 3.10 or newer.

```
pip install -r requirements.txt
```

| What | Command |
|---|---|
| Main El Gamal app (fetch certificate, encrypt AES key) | `python client/app/main.py` |
| Exchange window (encrypt a file / decrypt received files) | `python client/app/exchange_main.py` |
| Tests | `cd client` then `python -m unittest discover tests` |

Two tests that use a real private key are skipped unless `CRYPTO_PRIVATE_KEY_FILE` (path to a file holding the private key as one decimal integer) and `CRYPTO_MY_CERT_FILE` (path to my own certificate) are set. Neither file belongs in the repository. The exchange window also uses `CRYPTO_PRIVATE_KEY_FILE` to pre-fill its key file field.

## Key for verification

- The unencrypted AES key I sent to mperkin2: `client/results/aes_key_for_mperkin2.txt`.
- Its El Gamal-encrypted version: `client/results/aes_key_for_mperkin2.elgamal.txt`. It was uploaded to the shared Drive as `mperkin2_mgirama2_AES_enc_key.txt` (same contents, renamed to follow the Drive naming convention).
- The file I encrypted with that key: `client/results/mperkin2_mgirama2_Image_for_decryption.jpg.enc` (AES-256-GCM, also uploaded to the Drive). Its original image is `client/results/mperkin2_mgirama2_Image_to_decrypt.jpg`.

## Exchange results

`client/results/mgirama2_mperkin2_image.jpg` is the image the professor sent me, decrypted with my private key.

## Security note

- The AES key committed in `client/results/` is a single-use key created for this exchange. It must not be reused for anything else.
- My private key is not in the repository.
- The username and server IP are typed into the app and are not stored.
