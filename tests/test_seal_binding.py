"""The custodial seal is bound to its package identity, not just its class name.

Finding A3#1: previously a sealed unit's AAD was only the class name, so a sealed *custodial*
blob could be lifted out of one package and pasted into another (re-signed by the attacker),
and — if the custodial key ever leaked — decrypted there. Binding the package name, class,
tier, and key_id into the AEAD's associated data makes the seal refuse to open under any other
package's reconstructed identity. The loader rebuilds that AAD from the *signed manifest*, never
from the (untrusted) blob, so a transplant or relabel fails authentication.
"""

from __future__ import annotations

import copy
from pathlib import Path

import pytest

from skillpack import PolicyViolation, crypto, load
from skillpack.pack import canonical_digest, class_seal_aad, pack

EXAMPLE = Path(__file__).parents[1] / "examples" / "secure-review-pack"


def _pack(signing_key):
    return pack(EXAMPLE, signing_key, created="2026-06-13")


def test_custodial_blob_cannot_be_transplanted_even_with_the_key():
    """The headline attack: attacker has the leaked custodial key AND a re-signing key.

    They still cannot open a victim package's sealed custodial blob inside their own package,
    because the AAD binds the (different) package name.
    """
    # Victim package A.
    sk_a = crypto.generate_signing_key()
    res_a = _pack(sk_a)
    art_a = res_a.artifact
    leaked_key = res_a.custodial_keys["hardcoded_secret"]  # assume this key leaked

    # Attacker package B, re-signed by the attacker; victim's sealed blob transplanted in.
    sk_b = crypto.generate_signing_key()
    art_b = copy.deepcopy(_pack(sk_b).artifact)
    art_b["manifest"]["name"] = "attacker-pack"
    art_b["substance"]["hardcoded_secret"] = copy.deepcopy(art_a["substance"]["hardcoded_secret"])
    art_b["signature"] = crypto.sign(sk_b, canonical_digest(art_b))  # valid integrity

    # Attacker freely hands over the leaked key for whatever key_id is asked.
    provider = lambda ctx: bytes.fromhex(leaked_key)
    lp = load(art_b, accept_license=True, key_provider=provider)
    with pytest.raises(PolicyViolation):
        lp.verbatim("hardcoded_secret")


def test_genuine_custodial_open_still_works(packed, key_provider):
    # Sanity: the binding does not break the legitimate path. The loader rebuilds the same AAD
    # the packer used, so the genuine package opens.
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    assert "secret" in lp.verbatim("hardcoded_secret").lower()


def test_bundled_key_open_still_works_under_bound_aad(packed):
    artifact, _ = packed
    lp = load(artifact, accept_license=True)
    assert "trust boundary" in lp.verbatim("insecure_code")


def test_loader_does_not_trust_the_blobs_self_reported_key_id(packed, signing_key):
    """The key_id the loader asks the custodian for is rebuilt from the signed package+class.

    A blob whose self-reported ``key_id`` has been tampered (and the package re-signed) is
    opened under the manifest-derived key_id, not the blob's claim. The custodian is therefore
    consulted with a key_id bound to package identity, closing a confused-deputy gap where an
    attacker steers the custodian to release a key under an attacker-chosen name.
    """
    artifact, _ = packed
    bad = copy.deepcopy(artifact)
    bad["substance"]["hardcoded_secret"]["key_id"] = "attacker:relabeled"
    bad["signature"] = crypto.sign(signing_key, canonical_digest(bad))

    seen_key_ids = []

    def provider(ctx):
        seen_key_ids.append(ctx["key_id"])
        return None  # deny; we only care which key_id the loader asked for

    lp = load(bad, accept_license=True, key_provider=provider)
    with pytest.raises(Exception):
        lp.verbatim("hardcoded_secret")
    # The loader asked for the manifest-derived key_id, NOT the blob's tampered self-report.
    assert seen_key_ids == ["secure-review-pack:hardcoded_secret"]


def test_seal_aad_is_collision_free_on_field_boundaries():
    # Length-prefixed encoding: no two distinct field maps share AAD bytes even when values
    # would otherwise run together.
    a = class_seal_aad("ab", "c", "custodial", "ab:c")
    b = class_seal_aad("a", "bc", "custodial", "ab:c")
    assert a != b
