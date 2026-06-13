"""The three policy knobs are independent.

This is both a design assertion and a guardrail: a compiled skill format must not let one
declaration silently determine another. In particular, the *access* policy (license, logging)
is orthogonal to representation and key custody, and within a sealed tier the custody is a
free author choice. Nothing infers these from a content classifier.
"""

from __future__ import annotations

import pytest

from skillpack import Access, ClassPolicy, Custody, Tier


def test_access_is_orthogonal_to_tier_and_custody():
    # Cleartext-but-logged-and-licensed is valid (protect attribution, not confidentiality).
    ClassPolicy("a", Tier.SIGNED, Custody.NONE, Access(license_acceptance_required=True, log_access=True)).validate()
    # Sealed-but-license-free is valid (a paid pack a holder already owns, still sealed at rest).
    ClassPolicy("b", Tier.CUSTODIAL, Custody.AUTHOR, Access(license_acceptance_required=False, log_access=False)).validate()


def test_custody_is_free_within_custodial_tier():
    for custody in (Custody.PLATFORM, Custody.AUTHOR):
        ClassPolicy("c", Tier.CUSTODIAL, custody, Access()).validate()


def test_flipping_access_does_not_touch_tier_or_custody():
    base = dict(name="d", tier=Tier.CUSTODIAL, custody=Custody.AUTHOR)
    p1 = ClassPolicy(**base, access=Access(license_acceptance_required=True, log_access=True))
    p2 = ClassPolicy(**base, access=Access(license_acceptance_required=False, log_access=False))
    assert p1.tier == p2.tier and p1.custody == p2.custody
    assert p1.access != p2.access


def test_consistency_checks_reject_nonsense_pairs():
    # A holder for an unsealed unit is incoherent.
    with pytest.raises(ValueError):
        ClassPolicy("e", Tier.SIGNED, Custody.AUTHOR, Access()).validate()
    # A sealed unit with no holder is incoherent.
    with pytest.raises(ValueError):
        ClassPolicy("f", Tier.CUSTODIAL, Custody.NONE, Access()).validate()
