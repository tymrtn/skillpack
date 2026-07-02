"""CLI ``validate`` coverage for the Wave-3 leak fixes.

* The custodial-tier ``derived_verbatim`` guard is reported as a hard problem (exit non-zero).
* The always-open-interface (S1) advisory fires as a non-blocking ``warning:`` line when a
  custodial class's interface précis is long / imperative / mechanism-bearing, and does NOT fire
  when the précis states a category only.
"""

from __future__ import annotations

from pathlib import Path

from skillpack import cli

EXAMPLE = Path(__file__).parents[1] / "examples" / "secure-review-pack"


def _run(argv, capsys):
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def _scaffold(tmp_path: Path, *, manifest: str, interface: str, substance: dict[str, str]) -> Path:
    src = tmp_path / "pkg"
    (src / "substance").mkdir(parents=True)
    (src / "manifest.toml").write_text(manifest, encoding="utf-8")
    (src / "interface.md").write_text(interface, encoding="utf-8")
    for name, body in substance.items():
        (src / "substance" / f"{name}.md").write_text(body, encoding="utf-8")
    return src


_LICENSE = "[license]\nspdx='LicenseRef-x'\nterms='demo'\n"


def test_validate_rejects_custodial_derived_verbatim(tmp_path, capsys):
    manifest = (
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        + _LICENSE
        + "[class.secret]\ntier='custodial'\ncustody='author'\n"
        "representations=['verbatim','derived']\nderived_verbatim=true\n"
    )
    src = _scaffold(
        tmp_path,
        manifest=manifest,
        interface="# i\n\n- **`secret`** — credential category.\n",
        substance={"secret": "# secret\nbody content here\n"},
    )
    code, _out, err = _run(["validate", str(src)], capsys)
    assert code == 1
    assert "error:" in err
    assert "derived_verbatim is forbidden on the custodial tier" in err


def test_validate_warns_on_mechanism_bearing_custodial_precis(tmp_path, capsys):
    manifest = (
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        + _LICENSE
        + "[class.secret_method]\ntier='custodial'\ncustody='author'\n"
        "representations=['verbatim','derived']\n"
    )
    interface = (
        "# i\n\n- **`secret_method`** — compute the witness hash by concatenating the salt, "
        "derive the seal key, then encrypt and sign the payload before you flag a mismatch.\n"
    )
    src = _scaffold(
        tmp_path,
        manifest=manifest,
        interface=interface,
        substance={"secret_method": "# secret_method\nbody\n"},
    )
    code, out, err = _run(["validate", str(src)], capsys)
    # The warning never fails validation; it is advisory only.
    assert code == 0
    assert "ok:" in out
    assert "warning:" in err
    assert "interface précis" in err
    assert "category only" in err.lower()
    assert "never the mechanism" in err


def test_validate_no_warning_on_category_only_custodial_precis(tmp_path, capsys):
    manifest = (
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        + _LICENSE
        + "[class.secret]\ntier='custodial'\ncustody='author'\n"
        "representations=['verbatim','derived']\n"
    )
    src = _scaffold(
        tmp_path,
        manifest=manifest,
        interface="# i\n\n- **`secret`** — credential and key handling.\n",
        substance={"secret": "# secret\nbody\n"},
    )
    code, out, err = _run(["validate", str(src)], capsys)
    assert code == 0
    assert "ok:" in out
    assert "warning:" not in err


def test_validate_no_interface_warning_for_noncustodial_class(tmp_path, capsys):
    """A bundled-key class with an imperative précis is exempt — only custodial classes warn."""
    manifest = (
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        + _LICENSE
        + "[class.checker]\ntier='bundled-key'\ncustody='bundled'\n"
        "representations=['verbatim','derived']\n"
    )
    interface = (
        "# i\n\n- **`checker`** — compute, hash, derive, encrypt, sign, and flag every "
        "mechanism imaginable in this very long imperative description of how it works.\n"
    )
    src = _scaffold(
        tmp_path,
        manifest=manifest,
        interface=interface,
        substance={"checker": "# checker\nbody\n"},
    )
    code, _out, err = _run(["validate", str(src)], capsys)
    assert code == 0
    assert "warning:" not in err


def test_validate_example_pack_is_clean(capsys):
    """The bundled example demonstrates the convention: clean validate, no warnings."""
    code, out, err = _run(["validate", str(EXAMPLE)], capsys)
    assert code == 0
    assert "ok:" in out
    assert "warning:" not in err


# --- DX papercut (5): validate --strict class/interface drift -----------------

def test_strict_warns_on_class_not_in_interface(tmp_path, capsys):
    # A declared class whose name never appears in interface.md is invisible to routing. --strict
    # surfaces it as a non-blocking warning; the class that IS represented does not warn.
    manifest = (
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        + _LICENSE
        + "[class.shown]\ntier='signed'\ncustody='none'\n"
        + "[class.hidden]\ntier='signed'\ncustody='none'\n"
    )
    src = _scaffold(
        tmp_path,
        manifest=manifest,
        interface="# i\n\n- **`shown`** — the visible class.\n",
        substance={"shown": "# shown\nbody\n", "hidden": "# hidden\nbody\n"},
    )
    code, out, err = _run(["validate", str(src), "--strict"], capsys)
    # Advisory only — validation still passes.
    assert code == 0
    assert "ok:" in out
    assert "warning:" in err
    assert "class 'hidden' is declared in the manifest but not represented in interface.md" in err
    # The represented class is NOT flagged for drift.
    assert "class 'shown' is declared" not in err


def test_default_validate_is_silent_on_drift(tmp_path, capsys):
    # Without --strict, class/interface drift is NOT reported (default behavior unchanged).
    manifest = (
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        + _LICENSE
        + "[class.hidden]\ntier='signed'\ncustody='none'\n"
    )
    src = _scaffold(
        tmp_path,
        manifest=manifest,
        interface="# i\n\nNo class is named here.\n",
        substance={"hidden": "# hidden\nbody\n"},
    )
    code, out, err = _run(["validate", str(src)], capsys)
    assert code == 0
    assert "ok:" in out
    assert "not represented in interface.md" not in err


def test_strict_no_drift_warning_when_all_classes_represented(tmp_path, capsys):
    manifest = (
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        + _LICENSE
        + "[class.alpha]\ntier='signed'\ncustody='none'\n"
        + "[class.beta]\ntier='signed'\ncustody='none'\n"
    )
    src = _scaffold(
        tmp_path,
        manifest=manifest,
        interface="# i\n\n- **`alpha`** — first.\n- **`beta`** — second.\n",
        substance={"alpha": "# alpha\nbody\n", "beta": "# beta\nbody\n"},
    )
    code, out, err = _run(["validate", str(src), "--strict"], capsys)
    assert code == 0
    assert "ok:" in out
    assert "warning:" not in err


def test_strict_folds_in_s1_disjoint_per_class(tmp_path, capsys):
    # The fold: under --strict, a custodial class that is ABSENT from the interface gets only the
    # drift warning, while a custodial class that is PRESENT but mechanism-bearing gets only the S1
    # warning. The two advisories are per-class disjoint — never both for the same class.
    manifest = (
        "[package]\nname='p'\nauthor='a'\ninterface='interface.md'\n"
        + _LICENSE
        + "[class.absent_secret]\ntier='custodial'\ncustody='author'\n"
        + "[class.leaky_secret]\ntier='custodial'\ncustody='author'\n"
    )
    interface = (
        "# i\n\n- **`leaky_secret`** — compute the witness hash by concatenating the salt then "
        "encrypt and sign the payload before you flag a mismatch and reject it.\n"
    )
    src = _scaffold(
        tmp_path,
        manifest=manifest,
        interface=interface,
        substance={"absent_secret": "# absent_secret\nbody\n", "leaky_secret": "# leaky_secret\nbody\n"},
    )
    code, out, err = _run(["validate", str(src), "--strict"], capsys)
    assert code == 0
    assert "ok:" in out
    # absent_secret: drift only (it is missing from the interface), never the S1 mechanism advisory.
    assert "class 'absent_secret' is declared in the manifest but not represented" in err
    assert "custodial class 'absent_secret'" not in err
    # leaky_secret: S1 only (it IS present, but its précis leaks the mechanism), never a drift warning.
    assert "custodial class 'leaky_secret': interface précis looks" in err
    assert "class 'leaky_secret' is declared in the manifest but not represented" not in err


def test_strict_example_pack_is_clean(capsys):
    # The bundled example represents every class in its interface, so --strict adds no warnings.
    code, out, err = _run(["validate", str(EXAMPLE), "--strict"], capsys)
    assert code == 0
    assert "ok:" in out
    assert "warning:" not in err
