"""Tests for ``skillpack.diff`` — the review-only, content-free package comparison.

The contract under test:

* two builds of the *same* source compare as no-difference (a fresh seal key/nonce per build
  must not register as a change — substance is compared by plaintext digest, not ciphertext);
* a substance edit is flagged *only* by a digest mismatch, and the actual edited text never
  appears anywhere in the diff output (the central firewall property of this feature);
* an added class is reported as added;
* a tier change is reported in cleartext as a before/after;
* a version bump is reported as a version delta.

Packs are built with ``pack()`` directly (same as conftest) over throwaway source trees copied
into ``tmp_path`` and mutated, so each case controls exactly one axis of change.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from skillpack import crypto
from skillpack.diff import diff, render_text
from skillpack.pack import pack

EXAMPLE = Path(__file__).parents[1] / "examples" / "secure-review-pack"

# A distinctive phrase we inject into a class's substance so a leak test can grep for it. If this
# string ever shows up in the diff output, the diff leaked protected content.
SENTINEL = "ZZ_TOP_SECRET_REVIEWER_NOTE_ZZ"


@pytest.fixture
def signing_key():
    return crypto.generate_signing_key()


def _build(source_dir: Path, signing_key, *, created: str = "2026-06-13") -> dict:
    """Pack a source tree and return just the artifact (custodial keys are irrelevant to diff)."""
    return pack(source_dir, signing_key, created=created).artifact


def _copy_example(tmp_path: Path, name: str) -> Path:
    dest = tmp_path / name
    shutil.copytree(EXAMPLE, dest)
    return dest


def _set_version(src: Path, version: str | None) -> None:
    """Rewrite the manifest's [package] version (or remove it when *version* is None)."""
    mf = src / "manifest.toml"
    lines = mf.read_text(encoding="utf-8").splitlines(keepends=True)
    out = []
    for line in lines:
        if line.strip().startswith("version ="):
            if version is not None:
                out.append(f'version = "{version}"\n')
            # else: drop the line entirely -> an unversioned pack
        else:
            out.append(line)
    mf.write_text("".join(out), encoding="utf-8")


# --- the five required cases -------------------------------------------------

def test_identical_packs_have_no_diff(tmp_path, signing_key):
    """Two independent builds of the same source register as no difference.

    This is the load-bearing case: each ``pack`` draws a fresh seal key + nonce, so the sealed
    bytes differ between builds. If diff compared ciphertext it would scream "changed" here; it
    compares the plaintext digest, so identical source -> no diff.
    """
    src_a = _copy_example(tmp_path, "a")
    src_b = _copy_example(tmp_path, "b")
    a = _build(src_a, signing_key)
    b = _build(src_b, signing_key)

    d = diff(a, b)

    assert d["any_changes"] is False
    assert d["version"]["changed"] is False
    assert d["added_classes"] == []
    assert d["removed_classes"] == []
    assert d["changed_classes"] == {}
    assert "no differences" in render_text(d, name_a="a", name_b="b")


def test_substance_edit_is_flagged_by_digest_only_never_shown(tmp_path, signing_key):
    """A substance edit flips the digest flag — and the edited bytes never appear in the diff."""
    src_a = _copy_example(tmp_path, "a")
    src_b = _copy_example(tmp_path, "b")
    # Append a uniquely identifiable sentence to one class's substance in pack B only.
    target = src_b / "substance" / "insecure_code.md"
    target.write_text(target.read_text(encoding="utf-8") + f"\n\n{SENTINEL}\n", encoding="utf-8")

    a = _build(src_a, signing_key)
    b = _build(src_b, signing_key)
    d = diff(a, b)

    # Exactly the edited class is flagged, by digest mismatch, with no policy change.
    assert d["any_changes"] is True
    assert "insecure_code" in d["changed_classes"]
    rec = d["changed_classes"]["insecure_code"]
    assert rec["substance"] == {"comparable": True, "changed": True}
    assert rec["policy"] == {}  # nothing but substance changed
    # The unedited class is not reported as changed.
    assert "hardcoded_secret" not in d["changed_classes"]

    # FIREWALL: the protected content must not leak through the diff, in either rendering, and
    # not even the digests' preimages. Grep every byte of both outputs for the sentinel.
    text_out = render_text(d, name_a="a", name_b="b")
    json_out = json.dumps(d)
    assert SENTINEL not in text_out
    assert SENTINEL not in json_out
    # And the diff carries no raw substance field at all — only the changed/comparable booleans.
    assert set(rec["substance"]) == {"comparable", "changed"}
    assert "CHANGED (digest mismatch; content not shown)" in text_out


def test_added_class_is_reported(tmp_path, signing_key):
    src_a = _copy_example(tmp_path, "a")
    src_b = _copy_example(tmp_path, "b")
    # Declare a new signed class in pack B and give it a substance file.
    mf = src_b / "manifest.toml"
    mf.write_text(
        mf.read_text(encoding="utf-8")
        + '\n[class.path_traversal]\ntier = "signed"\ncustody = "none"\n'
        'representations = ["verbatim"]\nlicense_acceptance_required = true\nlog_access = true\n',
        encoding="utf-8",
    )
    (src_b / "substance" / "path_traversal.md").write_text(
        "# Guide: path_traversal\n\nCanonicalize paths before use.\n", encoding="utf-8"
    )

    a = _build(src_a, signing_key)
    b = _build(src_b, signing_key)
    d = diff(a, b)

    assert d["added_classes"] == ["path_traversal"]
    assert d["removed_classes"] == []
    assert d["any_changes"] is True
    assert "+ path_traversal" in render_text(d, name_a="a", name_b="b")


def test_tier_change_is_reported_in_cleartext(tmp_path, signing_key):
    """A tier change (and the custody change it implies) shows as a cleartext before/after."""
    src_a = _copy_example(tmp_path, "a")
    src_b = _copy_example(tmp_path, "b")
    # Flip insecure_code from bundled-key (sealed) to signed (cleartext): tier + custody change.
    mf = src_b / "manifest.toml"
    mf.write_text(
        mf.read_text(encoding="utf-8").replace(
            '[class.insecure_code]\ntier = "bundled-key"\ncustody = "bundled"',
            '[class.insecure_code]\ntier = "signed"\ncustody = "none"',
        ),
        encoding="utf-8",
    )

    a = _build(src_a, signing_key)
    b = _build(src_b, signing_key)
    d = diff(a, b)

    rec = d["changed_classes"]["insecure_code"]
    assert rec["policy"]["tier"] == {"from": "bundled-key", "to": "signed"}
    assert rec["policy"]["custody"] == {"from": "bundled", "to": "none"}
    # Same content, only policy moved -> substance reported unchanged, not flagged.
    assert rec["substance"]["changed"] is False
    out = render_text(d, name_a="a", name_b="b")
    assert "tier: bundled-key -> signed" in out
    assert "custody: bundled -> none" in out


def test_version_bump_is_reported(tmp_path, signing_key):
    src_a = _copy_example(tmp_path, "a")
    src_b = _copy_example(tmp_path, "b")
    _set_version(src_a, "0.1.0")
    _set_version(src_b, "0.2.0")

    a = _build(src_a, signing_key)
    b = _build(src_b, signing_key)
    d = diff(a, b)

    assert d["version"] == {"from": "0.1.0", "to": "0.2.0", "changed": True}
    assert d["any_changes"] is True
    assert "version: 0.1.0 -> 0.2.0" in render_text(d, name_a="a", name_b="b")


# --- supporting cases: optional version end to end ---------------------------

def test_unversioned_pack_round_trips_and_diffs(tmp_path, signing_key):
    """A pack with no [package] version carries version=None and diffs cleanly against a versioned one."""
    src_a = _copy_example(tmp_path, "a")
    src_b = _copy_example(tmp_path, "b")
    _set_version(src_a, None)        # unversioned
    _set_version(src_b, "1.0.0")     # versioned

    a = _build(src_a, signing_key)
    b = _build(src_b, signing_key)

    assert a["manifest"]["version"] is None
    d = diff(a, b)
    assert d["version"] == {"from": None, "to": "1.0.0", "changed": True}
    out = render_text(d, name_a="a", name_b="b")
    assert "(unversioned) -> 1.0.0" in out
