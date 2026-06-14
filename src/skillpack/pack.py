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


def artifact_digest(artifact: dict) -> str:
    """A stable short digest of the artifact's *content* (signature excluded).

    Binds a key-release decision or an access-log entry to the specific content being opened,
    so a custodian can refuse keys for the wrong package/version and a log entry is anchored to
    what was actually read.
    """
    return "sha256:" + hashlib.sha256(canonical_digest(artifact)).hexdigest()[:32]


def _derived_representation(text: str) -> dict:
    """A deliberately lossy representation: a one-line summary and a keyword index.

    Released under a looser policy than the verbatim text so an agent can *route over* the
    class — decide whether this guide is relevant — without the package handing over the
    method itself. See README §"Representation by class" for the honest caveat: for any
    class whose verbatim text must enter the model context to be useful, the derived
    representation buys nothing and you are back to relying on the seal.
    """
    words = re.findall(r"[a-zA-Z][a-zA-Z\-]{3,}", text.lower())
    stop = {"that", "this", "with", "from", "into", "have", "when", "should", "which", "code", "than"}
    freq: dict[str, int] = {}
    for w in words:
        if w not in stop:
            freq[w] = freq.get(w, 0) + 1
    keywords = [w for w, _ in sorted(freq.items(), key=lambda kv: (-kv[1], kv[0]))[:12]]
    # A non-verbatim descriptor: a keyword index plus coarse size. Deliberately NOT a line
    # copied from the guide — a copied first line would leak licensed substance for short or
    # dense guides (see README "Known limitations").
    summary = f"{len(keywords)} indexed terms across ~{len(text.split())} words"
    return {"summary": summary, "keywords": keywords, "policy": "open"}


def pack(source_dir: str | Path, signing_key: Ed25519PrivateKey, created: str) -> PackResult:
    """Compile *source_dir* into a signed artifact.

    *created* is an explicit ISO date string (passed in rather than read from the clock).
    Note: sealing draws a fresh random key and nonce per build, so artifacts are not
    byte-for-byte reproducible even from identical inputs.
    """
    source_dir = Path(source_dir)
    manifest: Manifest = load_manifest(source_dir)

    manifest_json = {
        "name": manifest.name,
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
        text = (source_dir / "substance" / f"{c.name}.md").read_text(encoding="utf-8")

        if "derived" in c.representations:
            derived[c.name] = _derived_representation(text)

        if c.tier is Tier.SIGNED:
            # Cleartext, integrity-protected only by the package signature.
            substance[c.name] = {"sealed": False, "text": text}
        else:
            key = crypto.generate_content_key()
            sealed = crypto.seal(key, text.encode("utf-8"), associated_data=c.name.encode())
            entry = {"sealed": True, **sealed}
            if c.tier is Tier.BUNDLED_KEY:
                # Honest obfuscation: the key rides along.
                entry["bundled_key"] = key.hex()
            else:  # CUSTODIAL: key withheld from the artifact
                entry["key_id"] = f"{manifest.name}:{c.name}"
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
