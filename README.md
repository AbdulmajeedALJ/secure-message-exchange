# Secure Message Exchange

A command-line tool that lets two parties exchange an encrypted file over an untrusted channel. It combines key agreement, key derivation, encryption, message authentication and digital signatures, and includes an experiment that shows why reusing an AES-CTR counter is unsafe.

> Demonstration prototype, not production software.

## Features

- **Signed key exchange:** finite-field Diffie-Hellman (RFC 3526 group 14) with pinned Ed25519 identity keys
- **Key derivation:** HKDF-SHA256 derives separate AES-256 and HMAC-SHA256 keys
- **Encryption:** AES-256-CBC (PKCS7) or AES-256-CTR, with a fresh random IV or counter per message
- **Integrity:** encrypt-then-MAC; the HMAC is checked before anything is decrypted
- **Authenticity:** the whole envelope is signed; tampered, replaced or mis-signed messages are rejected
- **Safe storage:** private keys are encrypted (PKCS8) and written with file mode 0600
- **Strict parsing:** duplicate JSON fields, unexpected fields and invalid base64 are rejected
- **Counter-reuse experiment:** reusing one CTR counter lets a known plaintext recover a second message

## How it works

```
Bob  --signed offer [label, DH public B, offer ID]-->  untrusted channel  -->  Alice
Alice: verify Bob's signature, create DH key pair, compute shared secret
       HKDF-SHA256(shared secret, random salt, transcript) -> AES key + HMAC key
Alice  --[offer, A, mode, IV, salt, ciphertext, HMAC, signature]-->  Bob
Bob:   verify Alice's signature and the offer, derive the same keys,
       check the HMAC, then decrypt. Output is written only if every check passes.
```

## Quick start

Requires Python 3.10+.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt

python3 -B test_secure_exchange.py     # run the 20 tests
python3 -B secure_exchange.py demo     # end-to-end demonstration
python3 -B secure_exchange.py misuse   # AES-CTR counter-reuse experiment
```

## Sender and receiver workflow

Each command asks for a local passphrase (12+ bytes) that protects the private key files.

```bash
mkdir runtime
python3 -B secure_exchange.py init --keys runtime/keys
python3 -B secure_exchange.py offer --keys runtime/keys \
  --out runtime/bob-offer.json --dh-key runtime/bob-dh.pem
python3 -B secure_exchange.py send --keys runtime/keys \
  --offer runtime/bob-offer.json --mode CBC \
  --message 'a non-block-aligned message' --out runtime/envelope.json
python3 -B secure_exchange.py receive --keys runtime/keys \
  --offer runtime/bob-offer.json --dh-key runtime/bob-dh.pem \
  --input runtime/envelope.json --out runtime/received.bin
```

Use `--mode CTR` to compare the two modes. A rejected envelope exits with code `2`, prints `"status": "rejected"`, and writes no output file. For scripted runs only, the passphrase can be supplied in the `SMX_KEY_PASSWORD` environment variable.

## Tests

`test_secure_exchange.py` contains 20 tests, all passing:

| Area | What is checked |
|---|---|
| Round trips | CBC and CTR recover the exact input, including 0 to 4097-byte and non-block-aligned files |
| Randomness | The same message encrypted twice gives different IVs and ciphertexts |
| Tampering | A changed ciphertext byte, IV, mode, label, salt or offer is rejected |
| HMAC layer | A re-signed but altered ciphertext still fails the HMAC check |
| Signatures | Valid Ed25519 signatures pass; modified messages and wrong signers fail |
| Key exchange | Both sides derive identical keys; AES and MAC subkeys differ; invalid DH values are rejected |
| Key storage | Encrypted keys load with the right passphrase only and are saved with mode 0600 |
| CLI | A tampered envelope exits with code 2 and leaves no output file |
| Misuse | Counter reuse exposes the XOR of two plaintexts; fresh counters do not |

## Scope and limits

- Uses vetted primitives from the `cryptography` library; no cryptography is hand-written.
- Files are processed in memory; there is no streaming for very large files.
- No replay protection, key revocation or certificate authority. Public identity keys must be exchanged and verified out of band.
- Endpoint compromise and weak passphrases are out of scope.

## Tech

Python, `cryptography` (Ed25519, Diffie-Hellman, HKDF, AES, HMAC), `unittest`
