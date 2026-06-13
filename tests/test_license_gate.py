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
    deny_all = lambda key_id: None
    lp = load(artifact, accept_license=True, key_provider=deny_all)
    with pytest.raises(KeyUnavailable):
        lp.verbatim("hardcoded_secret")
