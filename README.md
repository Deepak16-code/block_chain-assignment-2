# Blockchain Assignment 2 — Cryptography and Blockchain Fundamentals

A menu-driven Python console application demonstrating **SHA-256 hashing**, **ECDSA digital signatures (secp256k1)**, and a **dictionary-backed Vehicle Registration System** with duplicate number-plate prevention.

> **Zero external dependencies:** Implements pure-Python ECDSA over `secp256k1` (Bitcoin & Ethereum's elliptic curve) using only Python 3.9+ standard library modules (`hashlib`, `secrets`).

## Features

| Module | What It Does |
|---|---|
| **SHA-256 Hashing** | Accepts any text message and outputs its 64-character (256-bit) SHA-256 hex digest |
| **Digital Signature** | Generates a real `secp256k1` public–private key pair, signs messages with the private key, and verifies signatures with the public key (detecting tampered messages, altered signatures, or wrong keys) |
| **Vehicle Registration** | Stores Number Plate, Owner Name, and Model in a Python dictionary; retrieves records by plate with clear error messages; blocks empty fields and duplicate plates (case-insensitive & whitespace-normalized) |

## Menu Options (Loop)

1. Generate SHA-256 Hash
2. Generate Public-Private Key Pair (ECDSA `secp256k1`)
3. Sign a Message (Private Key)
4. Verify a Digital Signature (Public Key)
5. Register Vehicle (Store)
6. Retrieve Vehicle (Get)
7. List All Registered Vehicles
8. Exit

## Project Structure

```
.
├── crypto_blockchain_app.py       # Main menu-driven console app
├── ecdsa_secp256k1.py             # Pure-Python SHA-256 + ECDSA (secp256k1) module
├── test_crypto_blockchain_app.py  # Automated unittest suite
├── Blockchain assignment 2.docx.pdf
├── .gitignore
└── README.md
```

## How to Run

```bash
python crypto_blockchain_app.py
```

### Run Automated Tests

```bash
python -m unittest test_crypto_blockchain_app.py -v
```

> **Note:** `ecdsa_secp256k1.py` is written cleanly for learning and coursework demonstration. For production security systems, always use audited constant-time libraries such as `cryptography` / OpenSSL.

## GitHub Upload Instructions

```bash
git init
git add .
git commit -m "Add Cryptography and Blockchain Fundamentals assignment"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo-name>.git
git push -u origin main
```
