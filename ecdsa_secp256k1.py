"""
Pure-Python ECDSA over secp256k1 with SHA-256 (zero external dependencies).

Curve parameters match SEC 2 secp256k1 (used by Bitcoin and Ethereum):
    y^2 = x^3 + 7 (mod P)

NOTE: Intended for educational and assignment demonstration purposes.
Production systems should use audited constant-time libraries such as `cryptography`.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Optional, Tuple

# secp256k1 domain parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

Point = Optional[Tuple[int, int]]
G: Point = (GX, GY)
Signature = Tuple[int, int]


def _mod_inv(k: int, mod: int) -> int:
    """Return modular multiplicative inverse of k modulo mod."""
    if k == 0:
        raise ZeroDivisionError("Cannot invert 0.")
    return pow(k, -1, mod)


def _point_add(p1: Point, p2: Point) -> Point:
    """Add two points on the secp256k1 curve."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2 and y1 != y2:
        return None

    if x1 == x2:
        slope = ((3 * x1 * x1 + A) * _mod_inv(2 * y1, P)) % P
    else:
        slope = ((y2 - y1) * _mod_inv((x2 - x1) % P, P)) % P

    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return (x3, y3)


def _scalar_mult(k: int, point: Point) -> Point:
    """Compute k * point using double-and-add."""
    k %= N
    if k == 0 or point is None:
        return None

    result: Point = None
    addend: Point = point

    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1

    return result


def sha256_hex(message: str) -> str:
    """Return the lowercase SHA-256 hex digest of a UTF-8 string."""
    return hashlib.sha256(message.encode("utf-8")).hexdigest()


def _hash_to_int(message: str) -> int:
    digest = hashlib.sha256(message.encode("utf-8")).digest()
    return int.from_bytes(digest, "big") % N


def generate_keypair() -> Tuple[int, Tuple[int, int]]:
    """Generate a random (private_key, public_key_point) pair on secp256k1."""
    private_key = secrets.randbelow(N - 1) + 1
    public_key = _scalar_mult(private_key, G)
    assert public_key is not None
    return private_key, public_key


def format_public_key(public_key: Tuple[int, int]) -> str:
    """Return uncompressed hex representation (04 || x || y)."""
    x, y = public_key
    return f"04{x:064x}{y:064x}"


def parse_public_key(hex_key: str) -> Tuple[int, int]:
    """Parse an uncompressed hex public key (04 || x || y) and verify it lies on secp256k1."""
    cleaned = hex_key.strip().lower()
    if not cleaned.startswith("04") or len(cleaned) != 130:
        raise ValueError("Public key must be a 130-character hex string starting with '04'.")
    x = int(cleaned[2:66], 16)
    y = int(cleaned[66:130], 16)
    if not (0 <= x < P and 0 <= y < P and (y * y - (x * x * x + B)) % P == 0):
        raise ValueError("Public key point is not on the secp256k1 curve.")
    return (x, y)


def sign_message(message: str, private_key: int) -> Signature:
    """Sign a UTF-8 message using ECDSA (SHA-256 + secp256k1)."""
    if not (1 <= private_key < N):
        raise ValueError("Private key out of valid range.")
    z = _hash_to_int(message)

    while True:
        k = secrets.randbelow(N - 1) + 1
        point = _scalar_mult(k, G)
        if point is None:
            continue
        r = point[0] % N
        if r == 0:
            continue
        s = (_mod_inv(k, N) * (z + r * private_key)) % N
        if s == 0:
            continue
        return (r, s)


def verify_signature(message: str, signature: Signature, public_key: Tuple[int, int]) -> bool:
    """Verify an ECDSA signature (r, s) for a message and public key."""
    r, s = signature
    if not (1 <= r < N and 1 <= s < N):
        return False

    x, y = public_key
    if not (0 <= x < P and 0 <= y < P and (y * y - (x * x * x + B)) % P == 0):
        return False

    z = _hash_to_int(message)
    w = _mod_inv(s, N)
    u1 = (z * w) % N
    u2 = (r * w) % N

    point = _point_add(_scalar_mult(u1, G), _scalar_mult(u2, public_key))
    if point is None:
        return False
    return (point[0] % N) == r


def format_signature(signature: Signature) -> str:
    """Encode (r, s) as a 128-character hex string."""
    r, s = signature
    return f"{r:064x}{s:064x}"


def parse_signature(hex_sig: str) -> Signature:
    """Decode a 128-character hex string back into (r, s)."""
    cleaned = hex_sig.strip().lower()
    if len(cleaned) != 128:
        raise ValueError("Signature must be a 128-character hex string.")
    r = int(cleaned[:64], 16)
    s = int(cleaned[64:], 16)
    return (r, s)
