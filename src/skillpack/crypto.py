"""Cryptographic primitives for compiled skill packages.

Two jobs, kept deliberately small and boring:

* **Provenance + tamper-evidence** via Ed25519 detached signatures over a canonical
  digest of the package. Anyone with the author's public key can tell whether a package
  is authentic and unmodified.
* **Selective opacity** via AES-256-GCM. The *substance* of a package can be sealed so a
  plain text editor shows ciphertext while a licensed loader can open it.

Nothing here is novel cryptography, and that is the point. The contribution of a compiled
skill package is the *format and the policy*, not the cipher. See README §"A lock, not a
vault": the strength of the seal is exactly the strength of key custody, and the
bundled-key tier is honest obfuscation.
"""

from __future__ import annotations

import hashlib
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32  # AES-256
NONCE_BYTES = 12  # GCM standard nonce


# --- Ed25519 provenance ------------------------------------------------------

def generate_signing_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_key_hex(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes_raw()
    return raw.hex()


def private_key_hex(private_key: Ed25519PrivateKey) -> str:
    return private_key.private_bytes_raw().hex()


def signing_key_from_hex(hex_str: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(hex_str.strip()))


def fingerprint(public_key_hex_str: str) -> str:
    """A short, displayable fingerprint of a public key — for pinning and logs.

    A bare signature only proves the artifact was signed by *some* key carried inside it.
    To trust authorship, a verifier compares this fingerprint (or the full key) against one
    obtained out of band. See ``load(expect_public_key=...)``.
    """
    digest = hashlib.sha256(bytes.fromhex(public_key_hex_str.strip())).hexdigest()
    return "ed25519:" + digest[:16]


def sign(private_key: Ed25519PrivateKey, message: bytes) -> str:
    return private_key.sign(message).hex()


def verify(public_key_hex_str: str, signature_hex: str, message: bytes) -> bool:
    """Return True iff *signature_hex* is a valid signature of *message* by the key.

    Never raises on a bad signature; returns False so callers can branch cleanly.
    """
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex_str))
        pub.verify(bytes.fromhex(signature_hex), message)
        return True
    except (InvalidSignature, ValueError):
        return False


# --- AES-256-GCM selective opacity -------------------------------------------

def generate_content_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def seal_aad(fields: dict[str, str]) -> bytes:
    """Build canonical associated-data bytes from a small set of identity fields.

    The AAD is the immovable identity of a sealed unit: it is authenticated (not encrypted)
    by AES-GCM, so any of these fields the *opener* reconstructs must match exactly what the
    *sealer* committed to, or ``decrypt`` fails. We bind the package name, class name, tier,
    and — for withheld-key (custodial) units — the ``key_id``. That is what stops a sealed
    custodial blob from being lifted out of one package and pasted into another (a different
    package name yields different AAD, so GCM authentication fails) and stops a sealed unit
    from being silently relabelled in place (a different class/tier yields different AAD).

    The encoding is a sorted, length-prefixed, NUL-free join so no two distinct field maps can
    collide on the same byte string. We deliberately do NOT bind the whole-artifact digest:
    the digest is computed over the ciphertext, which depends on the AAD, so binding it would
    be circular. The package name + key_id give a stable identity that does not depend on the
    sealed bytes.
    """
    parts: list[bytes] = []
    for k in sorted(fields):
        v = fields[k]
        kb = k.encode("utf-8")
        vb = v.encode("utf-8")
        parts.append(f"{len(kb)}:".encode("ascii") + kb + f"={len(vb)}:".encode("ascii") + vb)
    return b"\x1f".join(parts)


def seal(key: bytes, plaintext: bytes, associated_data: bytes = b"") -> dict[str, str]:
    """Seal *plaintext* under *key*. Returns a JSON-serialisable dict.

    The associated_data is authenticated but not encrypted; we bind a unit's stable identity
    (package, class, tier, key_id — see :func:`seal_aad`) to the ciphertext so a sealed unit
    cannot be silently relabelled inside a package, nor transplanted into a different package.
    """
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    return {"nonce": nonce.hex(), "ciphertext": ciphertext.hex()}


def open_sealed(key: bytes, sealed: dict[str, str], associated_data: bytes = b"") -> bytes:
    nonce = bytes.fromhex(sealed["nonce"])
    ciphertext = bytes.fromhex(sealed["ciphertext"])
    return AESGCM(key).decrypt(nonce, ciphertext, associated_data)
