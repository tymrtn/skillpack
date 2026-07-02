"""Compile a source directory into a signed ``.skillpack`` artifact.

The artifact is a single JSON document so it is trivially inspectable — "compiled" here
means the *substance* is lowered behind a policy, not that the container is binary. Its
shape::

    {
      "format": "skillpack/1",
      "manifest": {...},                 # cleartext: name, license, interface, per-class policy
      "interface_md": "...",             # cleartext: the readable interface
      "derived":  {"<class>": {...}},    # looser-policy representation (summary + keywords)
      "substance": {"<class>": {...}},   # cleartext (signed tier) OR sealed (bundled/custodial)
      "public_key": "<ed25519 hex>",
      "signature": "<ed25519 hex over the canonical digest of everything above>"
    }

``pack()`` returns the artifact plus any *custodial keys* — keys for CUSTODIAL-tier classes
that are deliberately NOT placed in the artifact. The author hands those to a custodian
(platform or themselves); a loader cannot open those classes without them.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import crypto
from .manifest import Manifest, load_manifest
from .policy import Custody, Tier

FORMAT = "skillpack/1"


@dataclass
class PackResult:
    artifact: dict
    #: class name -> hex key, for CUSTODIAL classes whose key is NOT in the artifact.
    custodial_keys: dict[str, str]


def _assert_canonicalizable(value) -> None:
    """Reject values that have no single canonical JSON form.

    The signed bytes use sorted keys and tight separators — JCS-adjacent, sufficient for this
    format's string/int/bool/list/object data. Floats have no canonical textual form (and so
    different encoders disagree), so we forbid them outright rather than sign something a second
    implementation might re-serialize differently.
    """
    if isinstance(value, float):
        raise ValueError("artifact contains a float, which has no canonical form; use strings")
    if isinstance(value, dict):
        for v in value.values():
            _assert_canonicalizable(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _assert_canonicalizable(v)


def canonical_digest(artifact: dict) -> bytes:
    """Bytes signed/verified: the artifact minus its own ``signature`` field, canonicalised."""
    body = {k: v for k, v in artifact.items() if k != "signature"}
    _assert_canonicalizable(body)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def class_seal_aad(package_name: str, class_name: str, tier: str, key_id: str = "") -> bytes:
    """Reconstruct the associated-data bytes a sealed class was sealed under.

    The single source of truth for the AAD shape, used by both ``pack`` (at seal time) and the
    loader (at open time). The loader feeds it values drawn from the *signed manifest* — never
    from the (untrusted) substance blob — so a relabelled or transplanted blob is opened under
    the wrong AAD and fails AES-GCM authentication.
    """
    return crypto.seal_aad(
        {"package": package_name, "class": class_name, "tier": tier, "key_id": key_id}
    )


def substance_digest(text: str) -> str:
    """A one-way digest of a class's *plaintext* substance, computed at pack time.

    Stored in the (signed) manifest so a reviewer can tell whether two packs carry the *same*
    substance for a class without either pack revealing the bytes. It is a plain SHA-256 over
    the UTF-8 plaintext: identical substance yields an identical digest; any edit flips it. The
    digest is one-way, so publishing it leaks nothing about the content beyond "changed vs not".

    It is computed over the plaintext (not the sealed ciphertext) on purpose: ciphertext changes
    on every build (fresh key + nonce per seal), so a ciphertext digest could not distinguish a
    real edit from a re-pack of identical content. The plaintext digest is what makes ``diff``
    able to say "substance changed" vs "substance unchanged" across two independent builds.
    """
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def artifact_digest(artifact: dict) -> str:
    """A stable short digest of the artifact's *content* (signature excluded).

    Binds a key-release decision or an access-log entry to the specific content being opened,
    so a custodian can refuse keys for the wrong package/version and a log entry is anchored to
    what was actually read.
    """
    return "sha256:" + hashlib.sha256(canonical_digest(artifact)).hexdigest()[:32]


# A larger English stoplist than the original handful. The point is not completeness but to
# strip the high-frequency connective tissue that, combined with salience ranking, used to make
# the keyword index read back as a recognisable précis of the protected guide.
_STOPWORDS = frozenset(
    """
    a about above after again against all also am an and any are aren't as at be because been
    before being below between both but by can cannot could couldn't did didn't do does doesn't
    doing don't down during each else few for from further had hadn't has hasn't have haven't
    having he her here hers herself him himself his how however i if in into is isn't it its
    itself just let me more most must my myself no nor not now of off on once only onto or other
    our ours ourselves out over own per same shall she should shouldn't so some such than that the
    their theirs them themselves then there these they this those through to too under until up
    upon us very was wasn't we were weren't what when where which while who whom why will with
    would wouldn't you your yours yourself yourselves
    code use using used uses one two via etc eg ie may might also each first place point
    """.split()
)


#: Hard ceiling on how much of a guide's *distinct content vocabulary* the open derived view may
#: ever expose. The earlier de-salienced view capped at a fixed *count* (24) but dropped nothing
#: on a short/flat distribution — so a guide with ≤24 distinct content words handed back ~100% of
#: its vocabulary, and a split secret reassembled across adjacent keywords. We additionally cap by
#: an *absolute coverage fraction*: at most this share of the distinct content words survive, so a
#: short guide is lossy in proportion to its own size rather than only past an absolute threshold.
_MAX_DERIVED_COVERAGE = 0.5
#: Floor on the absolute term cap so the coverage rule never collapses a tiny guide's view to
#: nothing useful for routing while still dropping the *majority* of its vocabulary.
_MIN_DERIVED_TERMS = 4
#: Fixed-size set of coarse category buckets a *withheld* class is reduced to. Small and fixed so
#: the membership signal is genuinely lossy: many distinct guides collide into the same handful of
#: buckets, so the bucket set cannot be inverted back to the guide's vocabulary.
_WITHHELD_BUCKETS = 8
#: Hard ceiling on how many distinct buckets a withheld class may surface (≤8 per the requirement).
_MAX_WITHHELD_TOKENS = 8


def _content_freq(text: str) -> dict[str, int]:
    """Content-word frequency for *text*: tokens ≥4 chars, lowercased, stopwords removed."""
    freq: dict[str, int] = {}
    for w in re.findall(r"[a-zA-Z][a-zA-Z\-]{3,}", text.lower()):
        if w not in _STOPWORDS:
            freq[w] = freq.get(w, 0) + 1
    return freq


def _bucket_token(word: str) -> str:
    """Hash a content word into one of a small fixed set of category buckets.

    The bucket id is a stable, lossy hash of the word — a one-way, *many-to-one* mapping. Many
    distinct words land in the same bucket, so a bucket set is not invertible to the words that
    produced it: it answers a coarse "this guide draws on category N" without naming a term. We
    take a hex slice of a SHA-256 so the mapping is deterministic across builds (so two packs of
    the same substance bucket identically) without leaking the word.
    """
    h = hashlib.sha256(word.encode("utf-8")).hexdigest()
    return f"c{int(h[:8], 16) % _WITHHELD_BUCKETS}"


def _withheld_derived(text: str) -> dict:
    """The *only* routing signal a withheld (custodial) class may expose on an open surface.

    A withheld class's substance is sealed and key-gated, so its open derived view must not be a
    near-verbatim keyword index — on a short/dense guide the de-salienced index still returns
    ~100% of the content words, and a split secret reassembles across adjacent keywords. Instead
    we emit a coarse, lossy *membership* signal: a bounded (≤8) set of hash-bucketed category
    tokens. Routing degrades to "this withheld guide draws on these few categories"; the raw
    routing keywords never appear, and the bucket set cannot be inverted back to the vocabulary.
    """
    freq = _content_freq(text)
    buckets = sorted({_bucket_token(w) for w in freq})[:_MAX_WITHHELD_TOKENS]
    summary = (
        f"withheld routing: {len(buckets)} category bucket(s) "
        f"({_size_bucket(text)} guide; raw keywords withheld)"
    )
    return {
        "summary": summary,
        "keywords": [],          # never expose raw routing keywords for a withheld class
        "category_buckets": buckets,
        "policy": "withheld",
        "ranked": False,
    }


def _derived_representation(
    text: str, *, verbatim_routing: bool = False, withheld: bool = False
) -> dict:
    """A deliberately lossy routing descriptor for a class.

    The job of this view is *routing*: letting an agent decide whether a guide is relevant,
    without handing over the method itself. The earlier version emitted a salience-ranked
    keyword list — and a salience-ranked keyword list of a short, dense guide IS a recognisable
    fingerprint of the protected substance (the top terms reconstruct the gist). That is exactly
    the leak this representation is supposed to avoid.

    ``withheld=True`` (set for a sealed *custodial* class whose substance is key-gated) collapses
    the view to a coarse, lossy membership signal — a ≤8 set of hash-bucketed category tokens,
    with the raw routing keywords suppressed entirely. A withheld class must not be reconstructable
    from any open surface; see :func:`_withheld_derived`.

    Otherwise we emit a *bounded, alphabetised, de-salienced* term set: the most frequent terms
    are dropped (they carry the most reconstructive signal), the remainder are sorted
    alphabetically (so order conveys no ranking), capped — by both an absolute count and an
    *absolute coverage fraction* of the guide's distinct content vocabulary — and reported
    without counts. Capping by coverage is what makes a *short/flat* guide lossy: the earlier
    peak-shave dropped nothing when every term appeared about as often, so a short guide handed
    back ~100% of its words; now at most :data:`_MAX_DERIVED_COVERAGE` of the distinct content
    words ever survive. Routing — "does this guide mention SQL, deserialization, SSRF?" — still
    works on a membership test; reconstructing the guide does not. Size is bucketed, not exact.

    ``verbatim_routing=True`` opts a class back into the old salience-ranked, count-bearing
    index. It is OFF by default and only an author who has decided this class's routing view may
    leak emphasis should turn it on (per-class, via the manifest ``derived_verbatim`` knob).
    See README §"Representation by class". It is *ignored* for a withheld class — a custodial
    class can never opt its substance into an emphasis-leaking open index.
    """
    if withheld:
        # Withheld wins over every opt-in: a custodial class's substance cannot be exposed as a
        # raw or ranked keyword index on the open surface, only as a coarse membership signal.
        return _withheld_derived(text)

    freq = _content_freq(text)

    if verbatim_routing:
        # Opt-in legacy behaviour: salience-ranked, count-bearing. Leaks emphasis by design.
        ranked = sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
        keywords = [w for w, _ in ranked]
        summary = f"{len(keywords)} indexed terms across ~{len(text.split())} words"
        return {"summary": summary, "keywords": keywords, "policy": "open", "ranked": True}

    # Default hardened behaviour: shave the genuine *frequency peak* — the small number of terms
    # whose repetition reveals the guide's emphasis — then alphabetise and cap the survivors so
    # the view supports a membership test without revealing ranking, AND cap by absolute coverage
    # so a short/flat guide cannot retain ~100% of its content words.
    if freq:
        # Drop the frequency peak (only true outliers — the repeated, emphasised terms).
        distinct_counts = sorted(set(freq.values()), reverse=True)
        peak_floor = distinct_counts[1] if len(distinct_counts) > 1 else distinct_counts[0]
        survivors = sorted(w for w, c in freq.items() if c <= peak_floor)
        # Absolute-coverage cap: at most _MAX_DERIVED_COVERAGE of the guide's distinct content
        # vocabulary may survive (floored at _MIN_DERIVED_TERMS so routing stays possible, but
        # never above the vocabulary size). This is what makes a flat/short distribution lossy:
        # peak-shaving alone drops nothing when counts are uniform.
        distinct_vocab = len(freq)
        coverage_cap = max(_MIN_DERIVED_TERMS, int(distinct_vocab * _MAX_DERIVED_COVERAGE))
        cap = min(24, coverage_cap, distinct_vocab)
        # Deterministically thin the survivors down to the cap. Take an alphabetical stride so the
        # retained terms are spread across the vocabulary (not a contiguous A–C prefix that could
        # let an adjacent-keyword reassembly recover a run of the text), then re-sort.
        if len(survivors) > cap and cap > 0:
            stride = len(survivors) / cap
            survivors = sorted({survivors[int(i * stride)] for i in range(cap)})
    else:
        survivors = []
    keywords = survivors  # already alphabetical: order conveys no ranking
    summary = f"routing index: {len(keywords)} terms ({_size_bucket(text)} guide)"
    return {"summary": summary, "keywords": keywords, "policy": "open", "ranked": False}


def _size_bucket(text: str) -> str:
    """Coarse size band — enough to gauge weight, not an exact word count to fingerprint by."""
    n = len(text.split())
    if n < 100:
        return "short"
    if n < 400:
        return "medium"
    return "long"


def pack(source_dir: str | Path, signing_key: Ed25519PrivateKey, created: str) -> PackResult:
    """Compile *source_dir* into a signed artifact.

    *created* is an explicit ISO date string (passed in rather than read from the clock).
    Note: sealing draws a fresh random key and nonce per build, so artifacts are not
    byte-for-byte reproducible even from identical inputs.
    """
    source_dir = Path(source_dir)
    manifest: Manifest = load_manifest(source_dir)

    # Read each class's plaintext once, up front, so its content digest can be recorded in the
    # (signed) manifest. The digest is what lets `diff` compare substance across two packs
    # without either pack exposing bytes — see substance_digest().
    class_text = {
        c.name: (source_dir / "substance" / f"{c.name}.md").read_text(encoding="utf-8")
        for c in manifest.classes
    }

    manifest_json = {
        "name": manifest.name,
        # version is optional; carry it as null when unversioned so the artifact shape is stable
        # (inspect/diff branch on null) rather than the key being sometimes-present.
        "version": manifest.version,
        "author": manifest.author,
        "created": created,
        "license": {
            "spdx": manifest.license.spdx,
            "terms": manifest.license.terms,
            "acceptance_required": manifest.license.acceptance_required,
        },
        "interop": manifest.interop,
        "classes": [
            {
                "name": c.name,
                "tier": c.tier.value,
                "custody": c.custody.value,
                "representations": list(c.representations),
                "derived_verbatim": c.derived_verbatim,
                # One-way digest of the plaintext substance. Signed with the rest of the
                # manifest; reveals nothing but "same vs different" across packs.
                "substance_digest": substance_digest(class_text[c.name]),
                "access": {
                    "license_acceptance_required": c.access.license_acceptance_required,
                    "log_access": c.access.log_access,
                },
            }
            for c in manifest.classes
        ],
    }

    substance: dict[str, dict] = {}
    derived: dict[str, dict] = {}
    custodial_keys: dict[str, str] = {}

    for c in manifest.classes:
        text = class_text[c.name]

        if "derived" in c.representations:
            # A CUSTODIAL class's substance is sealed and key-gated, so its *open* derived view
            # must be withheld down to a coarse, lossy membership signal — never the raw routing
            # keywords, which on a short/dense guide return ~100% of the content words. The
            # derived_verbatim opt-in cannot override this; a custodial class can never expose an
            # emphasis-leaking open index of substance it deliberately withheld.
            withheld = c.tier is Tier.CUSTODIAL
            derived[c.name] = _derived_representation(
                text, verbatim_routing=c.derived_verbatim, withheld=withheld
            )

        if c.tier is Tier.SIGNED:
            # Cleartext, integrity-protected only by the package signature.
            substance[c.name] = {"sealed": False, "text": text}
        else:
            key = crypto.generate_content_key()
            key_id = f"{manifest.name}:{c.name}" if c.tier is Tier.CUSTODIAL else ""
            # Bind the unit's immovable identity into the AEAD's associated data: the package
            # name, class name, tier, and (custodial only) key_id. A blob sealed for this
            # package cannot be opened under the AAD a *different* package reconstructs, so a
            # transplanted custodial blob fails authentication even if its key leaks.
            aad = class_seal_aad(manifest.name, c.name, c.tier.value, key_id)
            sealed = crypto.seal(key, text.encode("utf-8"), associated_data=aad)
            entry = {"sealed": True, **sealed}
            if c.tier is Tier.BUNDLED_KEY:
                # Honest obfuscation: the key rides along.
                entry["bundled_key"] = key.hex()
            else:  # CUSTODIAL: key withheld from the artifact
                entry["key_id"] = key_id
                entry["custody"] = c.custody.value
                custodial_keys[c.name] = key.hex()
            substance[c.name] = entry

    artifact = {
        "format": FORMAT,
        "manifest": manifest_json,
        "interface_md": manifest.interface_summary,
        "derived": derived,
        "substance": substance,
        "public_key": crypto.public_key_hex(signing_key),
    }
    artifact["signature"] = crypto.sign(signing_key, canonical_digest(artifact))
    return PackResult(artifact=artifact, custodial_keys=custodial_keys)


def write_artifact(artifact: dict, path: str | Path) -> None:
    Path(path).write_text(json.dumps(artifact, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
