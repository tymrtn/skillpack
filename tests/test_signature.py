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
