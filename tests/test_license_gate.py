from __future__ import annotations

import pytest

from skillpack import KeyUnavailable, LicenseNotAccepted, load


def test_verbatim_blocked_without_license(packed):
    artifact, _ = packed
    lp = load(artifact)  # accept_license=False
    with pytest.raises(LicenseNotAccepted):
        lp.verbatim("insecure_code")


def test_verbatim_allowed_after_acceptance(packed):
    artifact, _ = packed
    lp = load(artifact, accept_license=True)
    assert lp.verbatim("insecure_code")


def test_custodial_blocked_without_key_even_with_license(packed):
    artifact, _ = packed
    lp = load(artifact, accept_license=True)  # no key_provider
    with pytest.raises(KeyUnavailable):
        lp.verbatim("hardcoded_secret")


def test_custodian_can_deny(packed):
    artifact, _ = packed
    deny_all = lambda ctx: None
    lp = load(artifact, accept_license=True, key_provider=deny_all)
    with pytest.raises(KeyUnavailable):
        lp.verbatim("hardcoded_secret")


def test_custodian_sees_binding_context(packed):
    """The key_provider receives the signer + package, not just a reusable key_id."""
    artifact, _ = packed
    seen = {}

    def provider(ctx):
        seen.update(ctx)
        return None  # deny; we only care about what context it got

    lp = load(artifact, accept_license=True, key_provider=provider)
    with pytest.raises(KeyUnavailable):
        lp.verbatim("hardcoded_secret")
    assert seen["package"] == "secure-review-pack"
    assert seen["class"] == "hardcoded_secret"
    assert seen["signer"] == artifact["public_key"]
    assert seen["signer_fingerprint"].startswith("ed25519:")
    assert seen["artifact_digest"].startswith("sha256:")  # release bound to this artifact
