"""Protection policy: three *independent* knobs.

A compiled skill package lets an author make three separate declarations about each unit of
substance. They are orthogonal on purpose:

1. ``tier`` — how the unit is represented/lowered in the artifact
   (cleartext-but-signed, sealed-with-a-bundled-key, or sealed-with-no-bundled-key).
2. ``custody`` — who holds the key that opens a sealed unit
   (nobody/not-sealed, bundled in the artifact, a platform/runtime, or the author).
3. ``access`` — the policy a loader must satisfy before it may open the unit
   (whether license acceptance is required, whether each open is logged for attribution).

These knobs are set by the **author, by hand, per unit**. ``skillpack`` does not infer them
from a content classifier, and it does not let any one knob determine another: you can hold
two fixed and vary the third (``tests/test_decoupling.py`` enforces this). Keeping
representation, key-release, and access policy decoupled is what makes the format honest —
an author can, for instance, ship a unit cleartext-but-logged, or sealed-but-license-free.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Tier(str, Enum):
    #: Stored as cleartext. The signature still gives provenance + tamper-evidence, but the
    #: substance is readable. Use when attribution — not confidentiality — is the goal.
    SIGNED = "signed"
    #: Sealed (AES-GCM) with a key bundled inside the artifact. Honestly: obfuscation. It
    #: stops casual copy/paste and makes the boundary unambiguous; a determined reader with
    #: the file recovers the key. This is the weak end of the spectrum, named as such.
    BUNDLED_KEY = "bundled-key"
    #: Sealed with a key that is NOT in the artifact. Opening requires a key from an external
    #: custodian (platform or author). This is where the seal becomes more than obfuscation.
    CUSTODIAL = "custodial"


class Custody(str, Enum):
    NONE = "none"        # not sealed
    BUNDLED = "bundled"  # key travels in the artifact (obfuscation)
    PLATFORM = "platform"  # a cooperating runtime holds/releases the key
    AUTHOR = "author"    # the author releases the key per their own policy


@dataclass(frozen=True)
class Access:
    #: A loader must record acceptance of the license before any sealed unit is opened.
    license_acceptance_required: bool = True
    #: Each open emits an access event (for attribution / leak provenance).
    log_access: bool = True


@dataclass(frozen=True)
class ClassPolicy:
    """The three independent knobs for one named class of substance."""

    name: str
    tier: Tier
    custody: Custody
    access: Access
    #: Which representations of this class the package carries. ``verbatim`` is the full
    #: text (gated by tier/custody/access); ``derived`` is a looser-policy representation
    #: (summary + keyword index) an agent can route over without reproducing the original.
    representations: tuple[str, ...] = ("verbatim",)
    #: Opt-in: emit the *salience-ranked, count-bearing* derived index for this class. OFF by
    #: default because a ranked keyword index of a short, dense guide is a recognisable
    #: fingerprint of the protected substance. Leave it False unless the author has decided
    #: this class's routing view may leak emphasis. Only meaningful when ``derived`` is among
    #: ``representations``.
    derived_verbatim: bool = False

    def validate(self) -> None:
        # These are *consistency* checks that reject nonsensical pairings (a key holder for an
        # unsealed unit; a sealed unit with no holder). They are NOT the coupling a compiled
        # skill format must avoid: nothing here lets the access policy or the choice of
        # representation determine key-release. Access is orthogonal to tier and custody, and
        # within the CUSTODIAL tier the custody (platform vs author) is a free author choice —
        # tests/test_decoupling.py enforces both.
        if self.tier is Tier.SIGNED and self.custody is not Custody.NONE:
            raise ValueError(f"class {self.name!r}: tier 'signed' is unsealed; custody must be 'none'")
        if self.tier in (Tier.BUNDLED_KEY, Tier.CUSTODIAL) and self.custody is Custody.NONE:
            raise ValueError(f"class {self.name!r}: sealed tier requires a non-'none' custody")
        if self.tier is Tier.BUNDLED_KEY and self.custody is not Custody.BUNDLED:
            raise ValueError(f"class {self.name!r}: tier 'bundled-key' implies custody 'bundled'")
        # A CUSTODIAL class withholds its substance behind a key the artifact does not carry, so
        # its *open* derived view must stay lossy (coarse category buckets, never the raw routing
        # keywords). ``derived_verbatim`` opts a class into the salience-ranked, count-bearing
        # index — a recognisable fingerprint of the protected text — which would re-expose on the
        # open surface exactly the substance custody was meant to gate. Forbid the combination so
        # an author cannot accidentally undo the custodial seal through the routing view.
        if self.tier is Tier.CUSTODIAL and self.derived_verbatim:
            raise ValueError(
                f"class {self.name!r}: derived_verbatim is forbidden on the custodial tier — a "
                f"custodial class's substance is key-gated, so its open routing view must stay "
                f"lossy (coarse category buckets only). Set derived_verbatim = false (or drop it) "
                f"for this class, or move it off the custodial tier if the routing view may leak "
                f"emphasis."
            )
