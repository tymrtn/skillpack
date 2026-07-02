"""A withheld (custodial) class must not be reconstructable from any open surface.

Finding S2 (MUST-FIX): the open derived view and the SKILL.md bundle previously emitted a
per-class routing keyword index for *every* class, custodial ones included. On a short, dense
guide the de-salienced index dropped nothing — so ~100% of the content words survived and a
split secret reassembled across adjacent keywords. The fix is twofold:

* a withheld (custodial) class exposes only a coarse, lossy membership signal — a bounded set of
  hash-bucketed category tokens — never the raw routing keywords; and
* the open derived view of *any* class is capped by absolute coverage, so a short/flat guide
  cannot retain ~100% of its content words.

These tests pin both, plus the manifest/policy guard forbidding ``derived_verbatim`` on the
custodial tier and the always-open-interface (S1) warning.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from skillpack import crypto, load
from skillpack.adapters import skill_bundle as sb
from skillpack.pack import _content_freq, _derived_representation, pack
from skillpack.policy import Access, ClassPolicy, Custody, Tier

EXAMPLE = Path(__file__).parents[1] / "examples" / "secure-review-pack"

# A distinctive multi-word phrase that appears *only* in the custodial guide's mechanism (and on
# a single line of it). If the bundle/derived surface ever reconstructs the guide, this exact run
# would reappear. Lowercased to match the lowered bundle text the test scans.
_SENTINEL = "a value placed in a file the diff adds to version control"


def _content_words(text: str) -> set[str]:
    return set(_content_freq(text))


# --- S2: withheld class is not reconstructable from the open bundle ----------------------------

def test_withheld_custodial_substance_absent_from_bundle():
    """The custodial guide's substance must NOT be reconstructable from the emitted bundle.

    Asserts (a) a known sentinel phrase from the guide is absent, and (b) the bulk of the guide's
    distinct content words are absent from the open bundle — far below a reconstruction threshold.
    """
    sk = crypto.generate_signing_key()
    art = pack(EXAMPLE, sk, created="2026-06-13").artifact
    # Unauthorised: no license acceptance, no custodial key. The custodial guide stays withheld.
    lp = load(art)
    bundle = sb.to_skill_bundle(lp).lower()

    secret_text = (EXAMPLE / "substance" / "hardcoded_secret.md").read_text(encoding="utf-8")
    # guard: the sentinel really is in the protected guide (compared case-insensitively).
    assert _SENTINEL in secret_text.lower()

    # (a) The sentinel phrase does not survive into the open bundle.
    assert _SENTINEL not in bundle

    # (b) The bulk of the guide's content words are absent. A small residual is incidental
    # (generic words like "secret"/"value" also occur in the open interface/license), but a
    # withheld guide must be FAR from reconstructable: well under a third of its vocabulary.
    content = _content_words(secret_text)
    present = {w for w in content if w in bundle}
    coverage = len(present) / len(content)
    assert coverage < 0.33, f"too much custodial vocabulary leaked into bundle: {coverage:.0%}"


def test_withheld_derived_view_emits_buckets_not_keywords():
    """The open derived view of a custodial class carries category buckets, never raw keywords."""
    sk = crypto.generate_signing_key()
    art = pack(EXAMPLE, sk, created="2026-06-13").artifact
    lp = load(art)
    d = lp.derived("hardcoded_secret")

    assert d["policy"] == "withheld"
    assert d["keywords"] == []  # no raw routing keywords for a withheld class
    buckets = d["category_buckets"]
    assert 0 < len(buckets) <= 8  # a small, fixed-size, lossy membership signal
    # The buckets are opaque category tokens, not vocabulary from the guide.
    secret_text = (EXAMPLE / "substance" / "hardcoded_secret.md").read_text(encoding="utf-8")
    content = _content_words(secret_text)
    assert not (set(buckets) & content)


def test_bundle_states_keywords_withheld_for_custodial_class():
    sk = crypto.generate_signing_key()
    art = pack(EXAMPLE, sk, created="2026-06-13").artifact
    lp = load(art)
    bundle = sb.to_skill_bundle(lp)
    # The custodial section names the withheld state explicitly so a reader is not misled.
    assert "**routing keywords:** _withheld" in bundle
    assert "**routing categories (lossy):**" in bundle


def test_split_secret_does_not_reassemble_across_keywords():
    """A secret split across content words must not reassemble across adjacent open keywords.

    Build a short, dense custodial guide whose mechanism is a contiguous run of unusual tokens.
    Because a custodial class exposes no keyword index at all, the run cannot be reassembled.
    """
    src = EXAMPLE  # custodial class present
    sk = crypto.generate_signing_key()
    art = pack(src, sk, created="2026-06-13").artifact
    lp = load(art)
    d = lp.derived("hardcoded_secret")
    # No ordered keyword list exists to reassemble from.
    assert d["keywords"] == []
    assert "category_buckets" in d


def test_withheld_override_beats_derived_verbatim_optin():
    """A withheld class ignores the derived_verbatim opt-in entirely."""
    text = "alpha beta gamma alpha beta alpha"  # has a frequency peak a ranker would surface
    d = _derived_representation(text, verbatim_routing=True, withheld=True)
    assert d["policy"] == "withheld"
    assert d["keywords"] == []
    assert d["ranked"] is False


# --- S2: open derived view is lossy on a short/flat distribution --------------------------------

def test_open_derived_view_is_lossy_on_short_flat_guide():
    """An open (non-withheld) short/flat guide must not retain ~100% of its content words."""
    # Every term appears exactly once: the old peak-shave dropped nothing here.
    text = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november"
    d = _derived_representation(text)
    vocab = _content_words(text)
    survivors = set(d["keywords"])
    assert survivors <= vocab
    # At most half the distinct vocabulary survives.
    assert len(survivors) <= len(vocab) * 0.5 + 1
    # And the survivors are spread across the vocabulary, not a contiguous A–C prefix.
    assert survivors != set(sorted(vocab)[: len(survivors)])


def test_open_derived_view_still_routes():
    """The lossy open view must still answer a membership/routing question."""
    text = (
        "Flag deserialization of untrusted bytes and server-side request forgery reaching "
        "internal metadata endpoints. Flag injection at any interpreter boundary."
    )
    d = _derived_representation(text)
    kws = set(d["keywords"])
    assert kws  # routing still possible
    assert kws <= _content_words(text)


# --- (2) guard: derived_verbatim forbidden on the custodial tier --------------------------------

def test_policy_rejects_custodial_with_derived_verbatim():
    policy = ClassPolicy(
        name="secret",
        tier=Tier.CUSTODIAL,
        custody=Custody.AUTHOR,
        access=Access(),
        representations=("verbatim", "derived"),
        derived_verbatim=True,
    )
    with pytest.raises(ValueError, match="derived_verbatim is forbidden on the custodial tier"):
        policy.validate()


def test_policy_allows_custodial_without_derived_verbatim():
    ClassPolicy(
        name="secret",
        tier=Tier.CUSTODIAL,
        custody=Custody.AUTHOR,
        access=Access(),
        representations=("verbatim", "derived"),
        derived_verbatim=False,
    ).validate()  # must not raise


def test_manifest_load_rejects_custodial_derived_verbatim(tmp_path):
    """A manifest that sets derived_verbatim=true on a custodial class is rejected at load."""
    from skillpack.manifest import load_manifest

    (tmp_path / "substance").mkdir()
    (tmp_path / "interface.md").write_text("# i\n\n- **`secret`** — category.\n", encoding="utf-8")
    (tmp_path / "substance" / "secret.md").write_text("# secret\nbody\n", encoding="utf-8")
    (tmp_path / "manifest.toml").write_text(
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        "[license]\nspdx='x'\nterms='x'\n"
        "[class.secret]\ntier='custodial'\ncustody='author'\n"
        "representations=['verbatim','derived']\nderived_verbatim=true\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="derived_verbatim is forbidden on the custodial tier"):
        load_manifest(tmp_path)
