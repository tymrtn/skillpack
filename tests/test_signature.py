from __future__ import annotations

import copy

import pytest

from skillpack import SignatureInvalid, load


def test_clean_package_verifies(packed):
    artifact, _ = packed
    load(artifact)  # does not raise


def test_tampered_substance_is_rejected(packed):
    artifact, _ = packed
    bad = copy.deepcopy(artifact)
    bad["substance"]["insecure_code"]["ciphertext"] = "00" * 32
    with pytest.raises(SignatureInvalid):
        load(bad)


def test_tampered_manifest_is_rejected(packed):
    artifact, _ = packed
    bad = copy.deepcopy(artifact)
    # Try to silently downgrade the custodial class to bundled-key.
    bad["manifest"]["classes"][0]["tier"] = "signed"
    with pytest.raises(SignatureInvalid):
        load(bad)


def test_swapped_public_key_is_rejected(packed, signing_key):
    from skillpack import crypto

    artifact, _ = packed
    bad = copy.deepcopy(artifact)
    bad["public_key"] = crypto.public_key_hex(crypto.generate_signing_key())
    with pytest.raises(SignatureInvalid):
        load(bad)


def test_self_signed_substitution_fails_provenance_pin(packed):
    """A forged package re-signed by an attacker key passes *integrity* but fails a pin.

    This is the honest boundary: a bare signature proves the package is unmodified, not who
    authored it. Pinning the genuine author's key (expect_public_key) is what rejects the forgery.
    """
    from skillpack import ProvenanceMismatch, crypto
    from skillpack.pack import canonical_digest

    artifact, _ = packed
    legit_pub = artifact["public_key"]

    attacker = crypto.generate_signing_key()
    forged = copy.deepcopy(artifact)
    forged["manifest"]["author"] = "Imbue Security Team"
    forged["public_key"] = crypto.public_key_hex(attacker)
    forged["signature"] = crypto.sign(attacker, canonical_digest(forged))

    # Integrity-only load accepts the forgery, but reports provenance is NOT pinned.
    assert load(forged).provenance_pinned is False
    # Pinning the real author's key rejects it.
    with pytest.raises(ProvenanceMismatch):
        load(forged, expect_public_key=legit_pub)
    # The genuine package passes the same pin.
    assert load(artifact, expect_public_key=legit_pub).provenance_pinned is True
