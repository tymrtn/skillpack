"""The open, license-free derived view must route without fingerprinting the protected text.

Finding A3#3/A1/A4: the derived representation is released under a looser policy than the
verbatim substance, so an unlicensed agent can route over a guide it may not reproduce. The
earlier view emitted a *salience-ranked, count-bearing* keyword list — and a salience-ranked
list of a short, dense guide is a recognisable précis of the protected text (the top terms
reconstruct the emphasis). These tests pin the hardened default: a bounded, alphabetised,
de-salienced term set that supports a membership test but reveals no ranking — and that the old
behaviour is available only as an explicit per-class opt-in.
"""

from __future__ import annotations

from pathlib import Path

from skillpack import crypto, load
from skillpack.pack import _derived_representation, pack

EXAMPLE = Path(__file__).parents[1] / "examples" / "secure-review-pack"


def test_default_derived_view_is_not_salience_ranked():
    text = (
        "Injection at any interpreter boundary. Wherever caller-influenced data reaches a SQL "
        "engine, a shell, an HTML renderer, an LDAP query, or an eval-like sink, require a "
        "parameterized path. Injection injection injection sql sql sql boundary boundary."
    )
    d = _derived_representation(text)
    assert d["ranked"] is False
    # Order conveys no ranking: keywords are alphabetised.
    assert d["keywords"] == sorted(d["keywords"])
    # The runaway-frequency term that a salience ranker would surface first is shaved off the
    # top, so the most reconstructive signal is not handed out.
    ranked = _derived_representation(text, verbatim_routing=True)
    top_ranked_terms = set(ranked["keywords"][:3])
    # At least one of the salience-top terms is dropped from the hardened view.
    assert not top_ranked_terms.issubset(set(d["keywords"]))


def test_default_derived_view_carries_no_counts_and_coarse_size():
    text = "alpha beta gamma " * 50
    d = _derived_representation(text)
    # No per-term counts leak; summary reports a coarse band, not an exact word count.
    assert "ranked" in d and d["ranked"] is False
    assert any(band in d["summary"] for band in ("short", "medium", "long"))
    assert "50" not in d["summary"]  # exact frequency not exposed


def test_derived_view_still_supports_routing_membership():
    # Routing must still work: a topical term present in the guide is discoverable in the view.
    text = (
        "Flag deserialization of untrusted bytes: pickle, java serialization, yaml unsafe-load. "
        "Flag server-side request forgery reaching internal metadata endpoints."
    )
    d = _derived_representation(text)
    kws = set(d["keywords"])
    assert "deserialization" in kws
    assert "forgery" in kws


def test_verbatim_routing_opt_in_restores_ranked_index():
    text = "boundary boundary boundary sink sink injection"
    d = _derived_representation(text, verbatim_routing=True)
    assert d["ranked"] is True
    # Ranked: most frequent term first.
    assert d["keywords"][0] == "boundary"


def test_packed_example_derived_is_hardened_by_default():
    sk = crypto.generate_signing_key()
    art = pack(EXAMPLE, sk, created="2026-06-13").artifact
    lp = load(art)  # open surface, no license
    d = lp.derived("insecure_code")
    assert d["policy"] == "open"
    assert d["ranked"] is False
    assert d["keywords"] == sorted(d["keywords"])
    assert len(d["keywords"]) > 0  # routing still possible
