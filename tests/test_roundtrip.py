from __future__ import annotations

from skillpack import load


def test_inspect_surface_is_open_without_license(packed):
    artifact, _ = packed
    lp = load(artifact)  # no license, no keys
    assert lp.name == "secure-review-pack"
    assert "secure-review-pack" in lp.interface()
    # derived representations are open
    d = lp.derived("insecure_code")
    assert d["policy"] == "open"
    assert d["summary"]
    assert len(d["keywords"]) > 0


def test_bundled_key_class_round_trips(packed):
    artifact, _ = packed
    lp = load(artifact, accept_license=True)
    text = lp.verbatim("insecure_code")  # bundled-key: opens without an external key
    assert "trust boundary" in text
    assert len(lp.access_log) == 1
    entry = lp.access_log[0]
    assert entry["class"] == "insecure_code"
    assert entry["tier"] == "bundled-key"
    assert entry["provenance_pinned"] is False  # no expect_key was pinned


def test_custodial_class_round_trips_with_key(packed, key_provider):
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    text = lp.verbatim("hardcoded_secret")
    assert "secret" in text.lower()


def test_substance_is_sealed_in_artifact(packed):
    # The whole point: the protected substance is not sitting in cleartext in the file.
    artifact, _ = packed
    insecure = artifact["substance"]["insecure_code"]
    secret = artifact["substance"]["hardcoded_secret"]
    assert insecure["sealed"] is True and "ciphertext" in insecure
    assert secret["sealed"] is True and "ciphertext" in secret
    # bundled-key carries its key (obfuscation); custodial does not.
    assert "bundled_key" in insecure
    assert "bundled_key" not in secret and "key_id" in secret
