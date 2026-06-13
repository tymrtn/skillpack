from __future__ import annotations

import tomllib

import pytest

from skillpack import KeyUnavailable, load
from skillpack.adapters import vet as vet_adapter


def test_emit_guides_toml_is_valid_and_keyed_by_issue_code(packed, key_provider):
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    text = vet_adapter.to_guides_toml(lp, mode="replace")

    parsed = tomllib.loads(text)
    assert set(parsed.keys()) == {"insecure_code", "hardcoded_secret"}
    assert "replace" in parsed["insecure_code"]
    # The rendered guide is the pack's ORIGINAL content, not vet's.
    assert "trust boundary" in parsed["insecure_code"]["replace"]


def test_emit_modes(packed, key_provider):
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    assert "prefix" in tomllib.loads(vet_adapter.to_guides_toml(lp, mode="prefix"))["insecure_code"]
    assert "suffix" in tomllib.loads(vet_adapter.to_guides_toml(lp, mode="suffix"))["insecure_code"]


def test_emit_requires_custodial_key(packed):
    artifact, _ = packed
    lp = load(artifact, accept_license=True)  # no key_provider -> custodial class can't render
    with pytest.raises(KeyUnavailable):
        vet_adapter.to_guides_toml(lp)


def test_bad_mode_rejected(packed, key_provider):
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    with pytest.raises(ValueError):
        vet_adapter.to_guides_toml(lp, mode="inject")
