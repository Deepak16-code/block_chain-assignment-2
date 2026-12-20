"""
Blockchain Assignment 2: Cryptography and Blockchain Fundamentals

Menu-driven console application covering:
1. SHA-256 Hashing of any user message
2. Digital Signatures using a public-private key pair (ECDSA on secp256k1 + SHA-256)
   - Generate key pair
   - Sign message with private key
   - Verify signature with public key (detects tampering!)
3. Vehicle Registration System (dictionary-backed)
   - Register vehicle (number plate, owner, model) with duplicate-plate prevention
   - Retrieve vehicle details by number plate with clear error handling
   - List all registered vehicles

Zero external dependencies — uses Python standard library only.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from ecdsa_secp256k1 import (
    Signature,
    format_public_key,
    format_signature,
    generate_keypair,
    parse_public_key,
    parse_signature,
    sha256_hex,
    sign_message,
    verify_signature,
)


def _normalize_plate(raw_plate: str) -> str:
    """Normalize a number plate for reliable case-insensitive uniqueness."""
    return " ".join(raw_plate.strip().upper().split())


@dataclass
class VehicleRecord:
    """Stored vehicle registration entry."""

    number_plate: str
    owner: str
    model: str
    registered_at: str


class VehicleRegistry:
    """Simple dictionary-based Vehicle Registration System with duplicate prevention."""

    def __init__(self) -> None:
        self._records: Dict[str, VehicleRecord] = {}

    def register_vehicle(self, number_plate: str, owner: str, model: str) -> Tuple[bool, str]:
        """Store a new vehicle. Rejects empty inputs and duplicate number plates."""
        plate = _normalize_plate(number_plate)
        clean_owner = owner.strip()
        clean_model = model.strip()

        if not plate:
            return False, "Number plate cannot be empty."
        if not clean_owner:
            return False, "Owner name cannot be empty."
        if not clean_model:
            return False, "Vehicle model cannot be empty."
        if plate in self._records:
            existing = self._records[plate]
            return (
                False,
                f"Duplicate Number Plate '{plate}'. Already registered to {existing.owner} ({existing.model}).",
            )

        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._records[plate] = VehicleRecord(
            number_plate=plate,
            owner=clean_owner,
            model=clean_model,
            registered_at=timestamp,
        )
        return True, f"Vehicle registered successfully: [{plate}] {clean_model} — Owner: {clean_owner}"

    def get_vehicle(self, number_plate: str) -> Tuple[bool, Optional[VehicleRecord], str]:
        """Retrieve vehicle details by number plate."""
        plate = _normalize_plate(number_plate)
        if not plate:
            return False, None, "Please enter a valid number plate."
        record = self._records.get(plate)
        if record is None:
            return False, None, f"Vehicle with number plate '{plate}' was not found."
        return True, record, "Vehicle found."

    def list_vehicles(self) -> List[VehicleRecord]:
        """Return all registered vehicles sorted by number plate."""
        return [self._records[p] for p in sorted(self._records)]


def display_menu() -> None:
    """Display the main interactive menu."""
    print("\n" + "=" * 54)
    print("   CRYPTOGRAPHY & BLOCKCHAIN FUNDAMENTALS")
    print("=" * 54)
    print("  1. Generate SHA-256 Hash")
    print("  2. Generate Public-Private Key Pair (ECDSA secp256k1)")
    print("  3. Sign a Message (Private Key)")
    print("  4. Verify a Digital Signature (Public Key)")
    print("  5. Register Vehicle (Store)")
    print("  6. Retrieve Vehicle (Get)")
    print("  7. List All Registered Vehicles")
    print("  8. Exit")
    print("=" * 54)


def main() -> None:
    """Run the menu-driven console loop."""
    registry = VehicleRegistry()
    private_key: Optional[int] = None
    public_key: Optional[Tuple[int, int]] = None
    last_message: Optional[str] = None
    last_signature: Optional[Signature] = None

    print("\nWelcome to Cryptography & Blockchain Fundamentals!")
    print("Uses pure-Python SHA-256 and ECDSA (secp256k1) — no extra packages needed.")

    while True:
        display_menu()
        try:
            choice = input("Enter your choice (1-8): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting application. Goodbye!")
            break

        if choice == "1":
            message = input("Enter message to hash: ")
            digest = sha256_hex(message)
            print(f"\n  Message : {message!r}")
            print(f"  SHA-256 : {digest}")
            print(f"  Length  : {len(digest)} hex characters ({len(digest) * 4} bits)")

        elif choice == "2":
            private_key, public_key = generate_keypair()
            last_message = None
            last_signature = None
            print("\n[OK] New ECDSA (secp256k1) key pair generated!")
            print(f"  Private Key (keep secret!) : {private_key:064x}")
            print(f"  Public Key  (shareable)    : {format_public_key(public_key)}")

        elif choice == "3":
            if private_key is None or public_key is None:
                auto = input("No key pair found. Generate one now? (y/n): ").strip().lower()
                if auto != "y":
                    print("[INFO] Please generate a key pair first (Option 2).")
                    continue
                private_key, public_key = generate_keypair()
                print("\n[OK] Key pair generated.")
                print(f"  Private Key : {private_key:064x}")
                print(f"  Public Key  : {format_public_key(public_key)}")

            message = input("Enter message to sign: ")
            sig = sign_message(message, private_key)
            last_message = message
            last_signature = sig
            print("\n[OK] Message signed with Private Key!")
            print(f"  Message       : {message!r}")
            print(f"  SHA-256 Hash  : {sha256_hex(message)}")
            print(f"  Signature Hex : {format_signature(sig)}")

        elif choice == "4":
            use_last = False
            if last_signature is not None and public_key is not None:
                ans = input("Use the last generated signature and public key? (y/n): ").strip().lower()
                use_last = ans == "y"

            if use_last:
                assert last_signature is not None and public_key is not None
                prompt = f"Enter message to verify (press Enter for {last_message!r}): "
                entered = input(prompt)
                verify_msg = last_message if entered == "" else entered
                assert verify_msg is not None
                is_valid = verify_signature(verify_msg, last_signature, public_key)
            else:
                try:
                    verify_msg = input("Enter message to verify: ")
                    sig_hex = input("Enter signature (128-char hex): ")
                    pub_hex = input("Enter public key (130-char hex starting with 04): ")
                    sig_parsed = parse_signature(sig_hex)
                    pub_parsed = parse_public_key(pub_hex)
                    is_valid = verify_signature(verify_msg, sig_parsed, pub_parsed)
                except ValueError as exc:
                    print(f"[ERROR] Invalid input: {exc}")
                    continue

            if is_valid:
                print("\n[VALID SIGNATURE] The signature matches the message and public key!")
            else:
                print("\n[INVALID SIGNATURE] Verification failed — message, signature, or key was altered!")

        elif choice == "5":
            plate = input("Enter Number Plate (e.g., MH12AB1234): ")
            owner = input("Enter Owner Name: ")
            model = input("Enter Vehicle Model (e.g., Hyundai Creta): ")
            ok, msg = registry.register_vehicle(plate, owner, model)
            print(("[OK] " if ok else "[ERROR] ") + msg)

        elif choice == "6":
            plate = input("Enter Number Plate to retrieve: ")
            ok, record, msg = registry.get_vehicle(plate)
            if ok and record is not None:
                print("\n--- Vehicle Details ---")
                print(f"  Number Plate  : {record.number_plate}")
                print(f"  Owner Name    : {record.owner}")
                print(f"  Vehicle Model : {record.model}")
                print(f"  Registered At : {record.registered_at}")
            else:
                print(f"[ERROR] {msg}")

        elif choice == "7":
            records = registry.list_vehicles()
            if not records:
                print("[INFO] No vehicles registered yet.")
            else:
                print(f"\n--- Registered Vehicles ({len(records)}) ---")
                for rec in records:
                    print(f"  [{rec.number_plate}] Owner: {rec.owner} | Model: {rec.model}")

        elif choice == "8":
            print("Exiting Cryptography & Blockchain Fundamentals. Goodbye!")
            break

        else:
            print("[ERROR] Invalid choice. Please enter a number from 1 to 8.")


if __name__ == "__main__":
    main()
