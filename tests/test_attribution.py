"""The access log is timestamped, artifact-bound, and persistable to durable JSONL."""

from __future__ import annotations

import json

import pytest

from skillpack import load
from skillpack.pack import artifact_digest


def test_access_log_entry_is_rich_and_bound(packed):
    artifact, _ = packed
    lp = load(artifact, accept_license=True)
    lp.verbatim("insecure_code")
    entry = lp.access_log[0]
    assert set(entry) >= {"open_id", "at", "class", "tier", "artifact_digest", "signer", "provenance_pinned"}
    assert entry["artifact_digest"] == artifact_digest(artifact)  # bound to the opened artifact
    assert entry["at"].endswith("+00:00")  # UTC timestamp
    assert len(entry["open_id"]) == 32


def test_write_access_log_appends_jsonl(packed, key_provider, tmp_path):
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    lp.verbatim("insecure_code")
    lp.verbatim("hardcoded_secret")
    path = tmp_path / "access.jsonl"
    assert lp.write_access_log(path) == 2

    lines = path.read_text().splitlines()
    assert len(lines) == 2
    classes = {json.loads(ln)["class"] for ln in lines}
    assert classes == {"insecure_code", "hardcoded_secret"}

    # Append-only: a second flush adds, does not overwrite.
    lp.write_access_log(path)
    assert len(path.read_text().splitlines()) == 4


def test_canonical_digest_rejects_floats(packed):
    from skillpack.pack import canonical_digest

    artifact, _ = packed
    artifact = dict(artifact)
    artifact["manifest"] = dict(artifact["manifest"])
    artifact["manifest"]["bogus_float"] = 1.5
    with pytest.raises(ValueError):
        canonical_digest(artifact)
