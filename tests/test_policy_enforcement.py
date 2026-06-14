"""The loader treats the signed manifest as the source of truth.

These cover two bypasses an earlier version allowed: opening content from the substance blob's
shape rather than the manifest's declared tier, and a class opting out of a globally required
license acceptance.
"""

from __future__ import annotations

import copy

import pytest

from skillpack import LicenseNotAccepted, PolicyViolation, crypto, load
from skillpack.pack import canonical_digest


def _resign(artifact, signing_key):
    artifact["signature"] = crypto.sign(signing_key, canonical_digest(artifact))
    return artifact


def test_manifest_tier_must_match_substance(packed, signing_key):
    # Relabel the bundled-key class as 'custodial' in the manifest, then re-sign. The substance
    # still carries a bundled key — the loader must reject the inconsistency rather than open it.
    artifact, _ = packed
    bad = copy.deepcopy(artifact)
    for c in bad["manifest"]["classes"]:
        if c["name"] == "insecure_code":
            c["tier"] = "custodial"
            c["custody"] = "author"
    _resign(bad, signing_key)

    lp = load(bad, accept_license=True)
    with pytest.raises(PolicyViolation):
        lp.verbatim("insecure_code")


def test_global_license_is_a_floor(packed, signing_key):
    # Class opts out of license acceptance, but the global license still requires it.
    artifact, _ = packed
    assert artifact["manifest"]["license"]["acceptance_required"] is True
    bad = copy.deepcopy(artifact)
    for c in bad["manifest"]["classes"]:
        if c["name"] == "insecure_code":
            c["access"]["license_acceptance_required"] = False
    _resign(bad, signing_key)

    lp = load(bad)  # no accept_license
    with pytest.raises(LicenseNotAccepted):
        lp.verbatim("insecure_code")
