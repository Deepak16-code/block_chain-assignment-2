"""Automated unit tests for Cryptography and Blockchain Fundamentals."""

import unittest

from crypto_blockchain_app import VehicleRegistry
from ecdsa_secp256k1 import (
    format_public_key,
    format_signature,
    generate_keypair,
    parse_public_key,
    parse_signature,
    sha256_hex,
    sign_message,
    verify_signature,
)


class TestCryptographyAndRegistry(unittest.TestCase):
    def test_sha256_known_vectors(self) -> None:
        self.assertEqual(
            sha256_hex(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            sha256_hex("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
        )

    def test_ecdsa_sign_and_verify_valid(self) -> None:
        priv, pub = generate_keypair()
        message = "Transfer 5 tokens from Alice to Bob"
        sig = sign_message(message, priv)
        self.assertTrue(verify_signature(message, sig, pub))

        # Round-trip hex serialization
        pub_rt = parse_public_key(format_public_key(pub))
        sig_rt = parse_signature(format_signature(sig))
        self.assertTrue(verify_signature(message, sig_rt, pub_rt))

    def test_ecdsa_rejects_tampered_message_and_wrong_key(self) -> None:
        priv1, pub1 = generate_keypair()
        _, pub2 = generate_keypair()
        message = "Original contract terms"
        sig = sign_message(message, priv1)

        self.assertFalse(verify_signature("Tampered contract terms", sig, pub1))
        self.assertFalse(verify_signature(message, sig, pub2))
        self.assertFalse(verify_signature(message, (sig[0], sig[1] ^ 1), pub1))

    def test_vehicle_registration_and_duplicate_rejection(self) -> None:
        reg = VehicleRegistry()
        ok, _ = reg.register_vehicle("mh12 ab 1234", "Priya Nair", "Honda City")
        self.assertTrue(ok)

        # Retrieve with different casing / spacing
        found, rec, _ = reg.get_vehicle("MH12   AB 1234")
        self.assertTrue(found)
        self.assertIsNotNone(rec)
        self.assertEqual(rec.owner, "Priya Nair")
        self.assertEqual(rec.model, "Honda City")

        # Reject duplicate plate
        dup_ok, dup_msg = reg.register_vehicle("MH12 AB 1234", "Other Person", "Swift")
        self.assertFalse(dup_ok)
        self.assertIn("Duplicate", dup_msg)

        # Missing vehicle error
        missing_ok, missing_rec, missing_msg = reg.get_vehicle("DL01ZZ9999")
        self.assertFalse(missing_ok)
        self.assertIsNone(missing_rec)
        self.assertIn("not found", missing_msg)

        # Empty field validation
        empty_ok, _ = reg.register_vehicle("", "Owner", "Model")
        self.assertFalse(empty_ok)


if __name__ == "__main__":
    unittest.main()
