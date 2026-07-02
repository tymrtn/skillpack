"""Optional [class.defaults] cuts per-class boilerplate; per-class values still win.

Item (d): an author can declare package-wide class defaults once and override only what differs
per class. 'defaults' is a reserved table name, not a unit of substance, so it never becomes a
ClassPolicy. Also covers the per-class ``derived_verbatim`` knob that gates the legacy
salience-ranked derived index.
"""

from __future__ import annotations

import textwrap

import pytest

from skillpack.manifest import load_manifest

_INTERFACE = "# demo interface\nsecure-review-pack\n"

_SUBSTANCE = "# guide\nOriginal demo content for the class.\n"


def _write_pack(tmp_path, manifest_toml, class_names):
    (tmp_path / "interface.md").write_text(_INTERFACE, encoding="utf-8")
    sub = tmp_path / "substance"
    sub.mkdir()
    for name in class_names:
        (sub / f"{name}.md").write_text(_SUBSTANCE, encoding="utf-8")
    (tmp_path / "manifest.toml").write_text(textwrap.dedent(manifest_toml), encoding="utf-8")
    return tmp_path


def test_class_defaults_applied_and_overridden(tmp_path):
    toml = """
        [package]
        name = "defaults-demo"
        version = "0.1.0"
        author = "Demo Author"
        interface = "interface.md"

        [license]
        spdx = "LicenseRef-demo"
        acceptance_required = true
        terms = "demo terms"

        [class.defaults]
        tier = "bundled-key"
        custody = "bundled"
        representations = ["verbatim", "derived"]
        log_access = true

        [class.alpha]
        # inherits everything from defaults

        [class.beta]
        # override the tier; a signed class needs custody 'none'
        tier = "signed"
        custody = "none"
    """
    src = _write_pack(tmp_path, toml, ["alpha", "beta"])
    m = load_manifest(src)

    names = {c.name for c in m.classes}
    assert names == {"alpha", "beta"}  # 'defaults' is reserved, not a class

    alpha = m.class_by_name("alpha")
    assert alpha.tier.value == "bundled-key"  # inherited
    assert alpha.custody.value == "bundled"
    assert "derived" in alpha.representations
    assert alpha.access.log_access is True

    beta = m.class_by_name("beta")
    assert beta.tier.value == "signed"  # overridden
    assert beta.custody.value == "none"
    # representations still inherited from defaults (not reset by the override).
    assert "derived" in beta.representations


def test_no_defaults_table_still_parses(tmp_path):
    # Backwards compatible: a manifest with no [class.defaults] behaves exactly as before.
    toml = """
        [package]
        name = "no-defaults"
        version = "0.1.0"
        author = "Demo Author"
        interface = "interface.md"

        [license]
        spdx = "LicenseRef-demo"
        acceptance_required = true
        terms = "demo terms"

        [class.solo]
        tier = "signed"
        custody = "none"
    """
    src = _write_pack(tmp_path, toml, ["solo"])
    m = load_manifest(src)
    assert [c.name for c in m.classes] == ["solo"]
    assert m.class_by_name("solo").derived_verbatim is False  # default off


def test_derived_verbatim_knob_parses(tmp_path):
    toml = """
        [package]
        name = "verbatim-routing-demo"
        version = "0.1.0"
        author = "Demo Author"
        interface = "interface.md"

        [license]
        spdx = "LicenseRef-demo"
        acceptance_required = true
        terms = "demo terms"

        [class.defaults]
        tier = "bundled-key"
        custody = "bundled"
        representations = ["verbatim", "derived"]

        [class.ranked]
        derived_verbatim = true

        [class.hardened]
        # derived_verbatim defaults to false
    """
    src = _write_pack(tmp_path, toml, ["ranked", "hardened"])
    m = load_manifest(src)
    assert m.class_by_name("ranked").derived_verbatim is True
    assert m.class_by_name("hardened").derived_verbatim is False


def test_defaults_only_with_no_real_class_is_rejected(tmp_path):
    # A manifest with only [class.defaults] declares no actual substance — must be rejected.
    toml = """
        [package]
        name = "empty"
        version = "0.1.0"
        author = "Demo Author"
        interface = "interface.md"

        [license]
        spdx = "LicenseRef-demo"
        acceptance_required = true
        terms = "demo terms"

        [class.defaults]
        tier = "signed"
        custody = "none"
    """
    (tmp_path / "interface.md").write_text(_INTERFACE, encoding="utf-8")
    (tmp_path / "substance").mkdir()
    (tmp_path / "manifest.toml").write_text(textwrap.dedent(toml), encoding="utf-8")
    with pytest.raises(ValueError):
        load_manifest(tmp_path)
