"""The SKILL.md skill-bundle adapter: a second consumer that needs no third-party tool.

These tests pin the bundle's *structure* — frontmatter trust facts, the always-open interface
and derived routing views, verbatim inlining only when the loader was authorised, and a withheld
(not crashed, not silently dropped) class when it was not.
"""

from __future__ import annotations

from skillpack import load
from skillpack.adapters import skill_bundle as sb


def _split_frontmatter(text: str) -> tuple[str, str]:
    """Return (frontmatter_without_fences, body) for a SKILL.md document."""
    assert text.startswith("---\n"), "bundle must open with a YAML frontmatter fence"
    _, fm, body = text.split("---\n", 2)
    return fm, body


def test_bundle_has_frontmatter_with_identity_and_provenance(packed, key_provider):
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    text = sb.to_skill_bundle(lp)

    fm, body = _split_frontmatter(text)
    assert f"name: '{lp.name}'" in fm
    assert "license:" in fm
    assert f"signer_fingerprint: '{lp.signer_fingerprint}'" in fm
    # Self-signed (no expect_public_key), so provenance must say so, not claim "pinned".
    assert "provenance: self-signed" in fm
    assert "license_accepted: true" in fm
    assert "generator: skillpack/skill_bundle" in fm


def test_bundle_includes_interface_and_every_class_section(packed, key_provider):
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    text = sb.to_skill_bundle(lp)

    assert "## Interface" in text
    assert "## License" in text
    # Every declared class gets its own H3 section.
    for class_name in lp.class_names():
        assert f"### {class_name}" in text
    # The derived routing view is present and labelled.
    assert "routing summary:" in text
    assert "routing keywords:" in text


def test_bundle_inlines_verbatim_when_authorised(packed, key_provider):
    artifact, _ = packed
    lp = load(artifact, accept_license=True, key_provider=key_provider)
    text = sb.to_skill_bundle(lp)

    # With license accepted AND the custodial key supplied, every class that DECLARES a
    # verbatim representation inlines its guide. An executable-only class never does — even
    # fully authorised, its substance is invoked, not read.
    verbatim_classes = [c for c in lp.class_names() if "verbatim" in lp.representations(c)]
    assert text.count("**Guide (verbatim):**") == len(verbatim_classes)
    # The inlined content is the pack's ORIGINAL substance, not a placeholder.
    assert "trust boundary" in text
    # The executable-only class gets an invocation note, and its sealed source stays sealed.
    assert "Executable (result-only):" in text
    assert "skillpack run" in text
    assert "_BASE" not in text and "_CONTEXT" not in text  # the scoring table must not leak


def test_bundle_withholds_class_when_not_authorised(packed):
    artifact, _ = packed
    # No license acceptance, no custodial key: nothing crosses the gate, but nothing is dropped.
    lp = load(artifact)
    text = sb.to_skill_bundle(lp)

    fm, _ = _split_frontmatter(text)
    assert "license_accepted: false" in fm
    # Every class still appears and still routes; none is inlined.
    for class_name in lp.class_names():
        assert f"### {class_name}" in text
    assert "Verbatim guide withheld" in text
    assert "**Guide (verbatim):**" not in text
    # Routing keywords are still emitted so an agent can decide relevance without the guide.
    assert "routing keywords:" in text


def test_bundle_provenance_pinned_when_key_matches(packed, key_provider):
    artifact, _ = packed
    pub = artifact["public_key"]
    lp = load(artifact, accept_license=True, key_provider=key_provider, expect_public_key=pub)
    fm, _ = _split_frontmatter(sb.to_skill_bundle(lp))
    assert "provenance: pinned" in fm


def test_bundle_yaml_scalar_escapes_quotes():
    # A name containing a single quote must not break the frontmatter; it is doubled.
    assert sb._yaml_scalar("O'Brien") == "'O''Brien'"
