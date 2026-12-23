# Blockchain Assignment 2 — Cryptography and Blockchain Fundamentals

A menu-driven Python console application demonstrating **SHA-256 hashing**, **ECDSA digital signatures (secp256k1)**, and a **dictionary-backed Vehicle Registration System** with duplicate number-plate prevention.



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
├── screenshots/                   # Terminal output screenshots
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

## Output Screenshots

### 1. Generate SHA-256 Hash
![SHA-256 Hash](screenshots/01_sha256_hash.png)

### 2. Generate ECDSA (secp256k1) Key Pair
![Generate Key Pair](screenshots/02_generate_keypair.png)

### 3. Sign Message with Private Key
![Sign Message](screenshots/03_sign_message.png)

### 4. Verify Digital Signature with Public Key
![Verify Signature](screenshots/04_verify_signature.png)

### 5. Register Vehicle 1
![Register Vehicle 1](screenshots/05_register_vehicle_1.png)

### 6. Register Vehicle 2
![Register Vehicle 2](screenshots/06_register_vehicle_2.png)

### 7. Retrieve Vehicle Details by Number Plate
![Retrieve Vehicle](screenshots/07_retrieve_vehicle.png)

### 8. List All Registered Vehicles & Exit
![List Vehicles and Exit](screenshots/08_list_vehicles_and_exit.png)


