"""Structural input guards are enforced by the library, not only the CLI.

Finding A3#2: a consumer that parsed JSON itself and called ``load(json.loads(text))`` used to
get none of the CLI's input hygiene — duplicate-key collapse, float rejection, tier-shape
checks. These tests pin that the *library* now defends each of those entry points.
"""

from __future__ import annotations

import copy
import json

import pytest

from skillpack import (
    LicenseNotAccepted,
    MalformedArtifact,
    PolicyViolation,
    SkillpackError,
    crypto,
    load,
    loads,
)
from skillpack.pack import canonical_digest


def test_load_rejects_float_as_clean_skillpack_error(packed):
    # A float has no canonical textual form. A bare json.loads -> load() consumer must still be
    # defended, and must see a SkillpackError (MalformedArtifact), not a raw ValueError.
    artifact, _ = packed
    bad = copy.deepcopy(artifact)
    bad["manifest"]["bogus_float"] = 1.5
    with pytest.raises(MalformedArtifact):
        load(bad)
    # And MalformedArtifact is a SkillpackError, so a consumer catching the family catches it.
    assert issubclass(MalformedArtifact, SkillpackError)


def test_loads_rejects_duplicate_keys_at_parse_time(packed):
    # Duplicate keys collapse silently under json.loads ("last wins"), hiding a key the signer
    # committed to. loads() installs an object_pairs_hook that refuses the ambiguous input.
    artifact, _ = packed
    text = json.dumps(artifact)
    # Inject a duplicate top-level "format" key into the raw JSON text.
    dup_text = text.replace("{", '{"format": "skillpack/1", "format": "evil",', 1)
    with pytest.raises(MalformedArtifact):
        loads(dup_text)


def test_loads_round_trips_a_clean_artifact(packed):
    # The text entry point still loads a clean artifact and exposes the same surface as load().
    artifact, _ = packed
    text = json.dumps(artifact)
    lp = loads(text)
    assert lp.name == "secure-review-pack"


def test_loads_surfaces_bad_json_as_skillpack_error():
    with pytest.raises(MalformedArtifact):
        loads("{not valid json")


def test_tier_shape_is_enforced_for_a_library_consumer(packed, signing_key):
    # The tier/shape guard lives in the library (LoadedPack.verbatim), so a consumer who never
    # touches the CLI is still defended. Relabel a bundled-key class as 'signed' and re-sign:
    # the substance is still sealed, so opening it must raise PolicyViolation.
    artifact, _ = packed
    bad = copy.deepcopy(artifact)
    for c in bad["manifest"]["classes"]:
        if c["name"] == "insecure_code":
            c["tier"] = "signed"
            c["custody"] = "none"
    bad["signature"] = crypto.sign(signing_key, canonical_digest(bad))

    lp = load(bad, accept_license=True)  # library entry point, no CLI
    with pytest.raises(PolicyViolation):
        lp.verbatim("insecure_code")
