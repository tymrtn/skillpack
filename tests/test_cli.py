"""CLI-layer tests: drive ``main()`` directly for the happy path and *every* error path.

Until now the suite never invoked ``argparse``/``main()`` at all — it exercised the library
(``pack``/``load``) but not the command surface a user actually types. Finding A5 (and A2 P0):
a user-triggerable failure must print a single clean ``error: ...`` line on stderr and exit
non-zero, never dump a raw traceback. These tests pin that contract for each failure family,
plus the two new authoring commands (``init``, ``validate``) and the overwrite/ISO-date guards.

We call ``cli.main(argv)`` in-process (fast, and it returns the exit code directly) and capture
stdout/stderr with ``capsys``. The convention asserted everywhere: a clean failure returns a
non-zero code AND writes a line beginning with ``error:`` to stderr.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from skillpack import cli

EXAMPLE = Path(__file__).parents[1] / "examples" / "secure-review-pack"


# --- helpers -----------------------------------------------------------------

def _run(argv, capsys):
    """Run the CLI in-process; return (exit_code, stdout, stderr)."""
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def _assert_clean_error(code, err):
    """A user-triggerable failure: non-zero exit AND an ``error:`` line, no bare traceback."""
    assert code != 0
    assert "error:" in err
    assert "Traceback (most recent call last)" not in err


@pytest.fixture
def author_key(tmp_path, capsys):
    """A generated signing key on disk (exercises the keygen happy path too)."""
    keyfile = tmp_path / "author.key"
    code, _, _ = _run(["keygen", "--out", str(keyfile)], capsys)
    assert code == 0
    return keyfile


@pytest.fixture
def example_pack(tmp_path, author_key, capsys):
    """Pack the bundled example (bundled-key + custodial classes) -> (artifact_path, keys_path)."""
    artifact = tmp_path / "ex.skillpack"
    keys = tmp_path / "keys.json"
    code, _, _ = _run(
        [
            "pack", str(EXAMPLE),
            "--key", str(author_key),
            "--created", "2026-06-13",
            "--out", str(artifact),
            "--custodial-out", str(keys),
        ],
        capsys,
    )
    assert code == 0
    return artifact, keys


# --- happy paths -------------------------------------------------------------

def test_keygen_writes_key(tmp_path, capsys):
    keyfile = tmp_path / "k.key"
    code, out, _ = _run(["keygen", "--out", str(keyfile)], capsys)
    assert code == 0
    assert keyfile.exists()
    assert "public key:" in out and "fingerprint:" in out


def test_pubkey_prints_full_hex_matching_keygen(tmp_path, capsys):
    # DX papercut (3): `pubkey <keyfile>` recovers the full 64-char hex public key — the value
    # --expect-key pins against — from a signing key file. inspect only shows the short
    # fingerprint, so this is how an author recovers the pin value later.
    keyfile = tmp_path / "author.key"
    code, kout, _ = _run(["keygen", "--out", str(keyfile)], capsys)
    assert code == 0
    # Pull the full key keygen printed at generation time, to assert pubkey reproduces it exactly.
    keygen_pub = next(
        line.split("public key:", 1)[1].strip()
        for line in kout.splitlines()
        if line.startswith("public key:")
    )

    code, out, err = _run(["pubkey", str(keyfile)], capsys)
    assert code == 0, err
    printed = out.strip()
    assert printed == keygen_pub
    # Exactly the 64-char hex, no 'ed25519:' fingerprint prefix, so it is capture-ready.
    assert len(printed) == 64
    assert all(ch in "0123456789abcdef" for ch in printed)
    assert "ed25519:" not in out


def test_pubkey_value_works_with_expect_key(tmp_path, author_key, capsys):
    # The recovered pubkey is exactly what --expect-key needs: a pack signed by this key, inspected
    # with --expect-key=<pubkey>, verifies provenance (pinned) rather than merely self-signed.
    code, out, _ = _run(["pubkey", str(author_key)], capsys)
    assert code == 0
    pubkey = out.strip()

    src = tmp_path / "src"
    (src / "substance").mkdir(parents=True)
    (src / "interface.md").write_text("# iface\n", encoding="utf-8")
    (src / "manifest.toml").write_text(
        '[package]\nname = "pk"\nauthor = "A"\ninterface = "interface.md"\n'
        '[license]\nspdx = "X"\nacceptance_required = false\nterms = "t"\n'
        '[class.g]\ntier = "signed"\ncustody = "none"\nlog_access = false\n'
        'license_acceptance_required = false\n',
        encoding="utf-8",
    )
    (src / "substance" / "g.md").write_text("# g\nbody\n", encoding="utf-8")
    artifact = tmp_path / "pk.skillpack"
    code, _, err = _run(
        ["pack", str(src), "--key", str(author_key), "--created", "2026-06-13", "--out", str(artifact)],
        capsys,
    )
    assert code == 0, err
    code, iout, ierr = _run(["inspect", str(artifact), "--expect-key", pubkey], capsys)
    assert code == 0, ierr
    assert "provenance VERIFIED" in iout


def test_pubkey_nonhex_keyfile_is_clean_error(tmp_path, capsys):
    bad = tmp_path / "bad.key"
    bad.write_text("not-a-hex-key\n", encoding="utf-8")
    code, _, err = _run(["pubkey", str(bad)], capsys)
    _assert_clean_error(code, err)


def test_pubkey_missing_keyfile_is_clean_error(tmp_path, capsys):
    code, _, err = _run(["pubkey", str(tmp_path / "nope.key")], capsys)
    _assert_clean_error(code, err)


def test_init_then_validate_then_pack_round_trip(tmp_path, author_key, capsys):
    # init scaffolds a tree that validates clean and packs without error — the whole point of
    # the authoring commands is that their output is immediately a valid package.
    dest = tmp_path / "scaffold"
    code, out, _ = _run(["init", str(dest)], capsys)
    assert code == 0
    assert (dest / "manifest.toml").is_file()
    assert (dest / "interface.md").is_file()
    assert (dest / "substance" / "example_guide.md").is_file()

    code, out, err = _run(["validate", str(dest)], capsys)
    assert code == 0, err
    assert out.startswith("ok:")

    artifact = tmp_path / "scaffold.skillpack"
    code, _, err = _run(
        ["pack", str(dest), "--key", str(author_key), "--created", "2026-06-13", "--out", str(artifact)],
        capsys,
    )
    assert code == 0, err
    assert artifact.is_file()


def test_init_empty_omits_example_class_and_validates(tmp_path, author_key, capsys):
    # DX papercut (2): `init --empty` scaffolds a VALID pack with no `example_guide` placeholder,
    # so a multi-class author has nothing to delete (and cannot strand an orphan/missing-substance
    # error by half-deleting it). It seeds one starter class named after the pack instead.
    dest = tmp_path / "empty"
    code, out, err = _run(["init", str(dest), "--name", "Cool Pack", "--empty"], capsys)
    assert code == 0, err
    # No placeholder example class survives, in the manifest or on disk.
    manifest = (dest / "manifest.toml").read_text(encoding="utf-8")
    assert "example_guide" not in manifest
    assert not (dest / "substance" / "example_guide.md").exists()
    # The pack name is slugified into one real starter class that exists on disk.
    assert "[class.cool_pack]" in manifest
    assert (dest / "substance" / "cool_pack.md").is_file()

    # The scaffold validates clean (a zero-class pack would NOT) ...
    code, vout, verr = _run(["validate", str(dest)], capsys)
    assert code == 0, verr
    assert vout.startswith("ok:")
    # ... and packs without error.
    artifact = tmp_path / "empty.skillpack"
    code, _, perr = _run(
        ["pack", str(dest), "--key", str(author_key), "--created", "2026-06-13", "--out", str(artifact)],
        capsys,
    )
    assert code == 0, perr
    assert artifact.is_file()


def test_init_no_example_alias_matches_empty(tmp_path, capsys):
    # --no-example is an alias for --empty: same behavior, no placeholder example class.
    dest = tmp_path / "alias"
    code, _, err = _run(["init", str(dest), "--no-example", "--name", "p"], capsys)
    assert code == 0, err
    assert "example_guide" not in (dest / "manifest.toml").read_text(encoding="utf-8")
    assert (dest / "substance" / "p.md").is_file()


def test_init_default_unchanged_keeps_example(tmp_path, capsys):
    # Default init behavior is unchanged: the example_guide placeholder is still scaffolded.
    dest = tmp_path / "default"
    code, _, err = _run(["init", str(dest), "--name", "p"], capsys)
    assert code == 0, err
    assert (dest / "substance" / "example_guide.md").is_file()
    assert "[class.example_guide]" in (dest / "manifest.toml").read_text(encoding="utf-8")


def test_inspect_happy(example_pack, capsys):
    artifact, _ = example_pack
    code, out, _ = _run(["inspect", str(artifact)], capsys)
    assert code == 0
    assert "secure-review-pack" in out
    assert "## classes" in out


def test_inspect_unversioned_pack(tmp_path, author_key, capsys):
    # A pack whose [package] omits version inspects as "(unversioned)" rather than "vNone".
    src = tmp_path / "src"
    (src / "substance").mkdir(parents=True)
    (src / "interface.md").write_text("# iface\n", encoding="utf-8")
    (src / "manifest.toml").write_text(
        '[package]\nname = "noversion"\nauthor = "A"\ninterface = "interface.md"\n'
        '[license]\nspdx = "X"\nacceptance_required = false\nterms = "t"\n'
        '[class.g]\ntier = "signed"\ncustody = "none"\nlog_access = false\n'
        'license_acceptance_required = false\n',
        encoding="utf-8",
    )
    (src / "substance" / "g.md").write_text("# g\nbody\n", encoding="utf-8")
    artifact = tmp_path / "nv.skillpack"
    code, _, err = _run(
        ["pack", str(src), "--key", str(author_key), "--created", "2026-06-13", "--out", str(artifact)],
        capsys,
    )
    assert code == 0, err
    code, out, _ = _run(["inspect", str(artifact)], capsys)
    assert code == 0
    assert "(unversioned)" in out


def _pack_variant(src_dir, out_path, author_key, capsys, *, created="2026-06-13"):
    code, _, err = _run(
        ["pack", str(src_dir), "--key", str(author_key), "--created", created, "--out", str(out_path)],
        capsys,
    )
    assert code == 0, err
    return out_path


def test_diff_cli_text_and_json(tmp_path, author_key, capsys):
    # Build two packs from copies of the example: bump version + edit one class's substance.
    import shutil

    a_src = tmp_path / "a_src"
    b_src = tmp_path / "b_src"
    shutil.copytree(EXAMPLE, a_src)
    shutil.copytree(EXAMPLE, b_src)
    # bump version in B
    mf = b_src / "manifest.toml"
    mf.write_text(mf.read_text().replace('version = "0.1.0"', 'version = "0.2.0"'), encoding="utf-8")
    # edit a class's substance in B with a sentinel that must NOT leak into the diff
    secret = "QQ_DO_NOT_LEAK_QQ"
    tgt = b_src / "substance" / "insecure_code.md"
    tgt.write_text(tgt.read_text() + f"\n{secret}\n", encoding="utf-8")

    a = _pack_variant(a_src, tmp_path / "a.skillpack", author_key, capsys)
    b = _pack_variant(b_src, tmp_path / "b.skillpack", author_key, capsys, created="2026-06-20")

    # text mode
    code, out, _ = _run(["diff", str(a), str(b)], capsys)
    assert code == 0
    assert "version: 0.1.0 -> 0.2.0" in out
    assert "insecure_code" in out
    assert "content not shown" in out
    assert secret not in out  # FIREWALL: no substance bytes in diff output

    # json mode
    code, out, _ = _run(["diff", str(a), str(b), "--json"], capsys)
    assert code == 0
    parsed = json.loads(out)
    assert parsed["version"]["to"] == "0.2.0"
    assert parsed["changed_classes"]["insecure_code"]["substance"]["changed"] is True
    assert secret not in out


def test_diff_cli_rejects_tampered_pack(example_pack, tmp_path, author_key, capsys):
    # diff verifies each pack's signature before comparing: a tampered pack is a clean error,
    # not a diff. Corrupt the signature on a copy and diff it against the good one.
    good, _ = example_pack
    art = json.loads(good.read_text(encoding="utf-8"))
    art["signature"] = "00" * 64  # invalid signature
    bad = tmp_path / "bad.skillpack"
    bad.write_text(json.dumps(art), encoding="utf-8")
    code, _, err = _run(["diff", str(good), str(bad)], capsys)
    _assert_clean_error(code, err)


def test_open_bundled_key_happy(example_pack, capsys):
    artifact, _ = example_pack
    code, out, _ = _run(["open", str(artifact), "insecure_code", "--accept-license"], capsys)
    assert code == 0
    assert "trust boundary" in out


def test_open_custodial_happy_with_keys(example_pack, capsys):
    artifact, keys = example_pack
    code, out, _ = _run(
        ["open", str(artifact), "hardcoded_secret", "--accept-license", "--custodial-keys", str(keys)],
        capsys,
    )
    assert code == 0
    assert "secret" in out.lower()


def test_emit_skill_bundle_happy(example_pack, capsys):
    # The second consumer adapter, end to end through main(): a SKILL.md on stdout with
    # frontmatter and an inlined verbatim guide when fully authorised.
    artifact, keys = example_pack
    code, out, _ = _run(
        ["emit-skill-bundle", str(artifact), "--accept-license", "--custodial-keys", str(keys)],
        capsys,
    )
    assert code == 0
    assert out.startswith("---\n")
    assert "generator: skillpack/skill_bundle" in out
    assert "**Guide (verbatim):**" in out
    assert "trust boundary" in out


def test_emit_skill_bundle_out_file_keeps_stdout_clean(example_pack, tmp_path, capsys):
    # DX papercut (4): `--out <file>` writes the rendered bundle to disk; stdout stays empty so
    # nothing interleaves the machine-consumed artifact with human chatter or a status check.
    artifact, keys = example_pack
    dest = tmp_path / "SKILL.md"
    code, out, err = _run(
        ["emit-skill-bundle", str(artifact), "--accept-license", "--custodial-keys", str(keys),
         "--out", str(dest)],
        capsys,
    )
    assert code == 0, err
    assert out == ""  # stdout is clean — the whole point
    assert dest.is_file()
    body = dest.read_text(encoding="utf-8")
    assert body.startswith("---\n")
    assert "generator: skillpack/skill_bundle" in body
    assert "trust boundary" in body  # the authorised verbatim guide is inlined
    # A confirmation goes to stderr, not stdout.
    assert "wrote" in err and str(dest) in err


def test_emit_skill_bundle_out_matches_stdout_byte_for_byte(example_pack, tmp_path, capsys):
    # The file written by --out is exactly what stdout would have produced (same renderer).
    artifact, keys = example_pack
    code, stdout_out, _ = _run(
        ["emit-skill-bundle", str(artifact), "--accept-license", "--custodial-keys", str(keys)],
        capsys,
    )
    assert code == 0
    dest = tmp_path / "out.md"
    code, _, _ = _run(
        ["emit-skill-bundle", str(artifact), "--accept-license", "--custodial-keys", str(keys),
         "--out", str(dest)],
        capsys,
    )
    assert code == 0
    # Same renderer, same content. The only difference is the trailing-newline framing: `print`
    # to stdout appends one newline on top of the renderer's own trailing newline, whereas the
    # file carries exactly the rendered bytes (one trailing newline). Normalizing that single
    # difference, the file is byte-for-byte the rendered artifact.
    file_body = dest.read_text(encoding="utf-8")
    assert stdout_out.endswith("\n")
    assert file_body == stdout_out[:-1]
    assert file_body.endswith("\n")  # the renderer's own trailing newline is preserved


def test_emit_vet_guides_out_file(example_pack, tmp_path, capsys):
    artifact, keys = example_pack
    dest = tmp_path / "guides.toml"
    code, out, err = _run(
        ["emit-vet-guides", str(artifact), "--accept-license", "--custodial-keys", str(keys),
         "--out", str(dest)],
        capsys,
    )
    assert code == 0, err
    assert out == ""
    assert dest.is_file()
    assert "Generated by skillpack" in dest.read_text(encoding="utf-8")


def test_emit_vet_guides_out_plus_log(example_pack, tmp_path, capsys):
    # --out and --log coexist: the rendered guides go to the file, the access log to its own sink,
    # and stdout stays empty (both notices are on stderr).
    artifact, keys = example_pack
    dest = tmp_path / "g.toml"
    log = tmp_path / "access.jsonl"
    code, out, err = _run(
        ["emit-vet-guides", str(artifact), "--accept-license", "--custodial-keys", str(keys),
         "--out", str(dest), "--log", str(log)],
        capsys,
    )
    assert code == 0, err
    assert out == ""
    assert dest.is_file()
    assert log.is_file()
    assert "access-log" in err


def test_emit_default_still_stdout(example_pack, capsys):
    # Without --out, stdout remains the default sink (existing pipelines unchanged).
    artifact, keys = example_pack
    code, out, _ = _run(
        ["emit-skill-bundle", str(artifact), "--accept-license", "--custodial-keys", str(keys)],
        capsys,
    )
    assert code == 0
    assert out.startswith("---\n")


def test_validate_clean_pack(capsys):
    code, out, err = _run(["validate", str(EXAMPLE)], capsys)
    assert code == 0, err
    assert out.startswith("ok:")


# --- error paths (one per A5 finding) ----------------------------------------

def test_open_nonexistent_class_is_clean_error(example_pack, capsys):  # A5#1
    artifact, _ = example_pack
    code, _, err = _run(["open", str(artifact), "no_such_class", "--accept-license"], capsys)
    _assert_clean_error(code, err)
    assert "no such class" in err


def test_open_wrong_custodial_key_is_clean_error(example_pack, tmp_path, capsys):  # A5#2 / A5#8
    # A valid-hex but WRONG key: AES-GCM authentication fails. The loader wraps the InvalidTag
    # into a PolicyViolation; either way the CLI must surface a clean error, not a traceback.
    artifact, _ = example_pack
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"secure-review-pack:hardcoded_secret": "00" * 32}), encoding="utf-8")
    code, _, err = _run(
        ["open", str(artifact), "hardcoded_secret", "--accept-license", "--custodial-keys", str(wrong)],
        capsys,
    )
    _assert_clean_error(code, err)


def test_open_bundled_key_invalidtag_is_clean_error(example_pack, author_key, tmp_path, capsys):  # A5#8
    # Tamper the bundled key inside a bundled-key class and re-sign, so opening raises a *raw*
    # InvalidTag from the crypto layer (the custodial path wraps it; the bundled path does not).
    # main() must still convert it to a clean error rather than let InvalidTag escape.
    from skillpack import crypto
    from skillpack.pack import canonical_digest

    artifact_path, _ = example_pack
    art = json.loads(artifact_path.read_text(encoding="utf-8"))
    art["substance"]["insecure_code"]["bundled_key"] = "11" * 32
    sk = crypto.signing_key_from_hex(author_key.read_text(encoding="utf-8"))
    art["signature"] = crypto.sign(sk, canonical_digest(art))
    tampered = tmp_path / "tampered.skillpack"
    tampered.write_text(json.dumps(art), encoding="utf-8")

    code, _, err = _run(["open", str(tampered), "insecure_code", "--accept-license"], capsys)
    _assert_clean_error(code, err)


def test_float_in_artifact_is_clean_error(example_pack, tmp_path, capsys):  # A5#3
    artifact_path, _ = example_pack
    art = json.loads(artifact_path.read_text(encoding="utf-8"))
    art["manifest"]["bogus_float"] = 1.5  # a float has no canonical form
    bad = tmp_path / "float.skillpack"
    bad.write_text(json.dumps(art), encoding="utf-8")
    code, _, err = _run(["inspect", str(bad)], capsys)
    _assert_clean_error(code, err)
    assert "float" in err


def test_empty_pack_dir_is_clean_error(tmp_path, author_key, capsys):  # A5#4
    empty = tmp_path / "empty"
    empty.mkdir()
    code, _, err = _run(
        ["pack", str(empty), "--key", str(author_key), "--created", "2026-06-13", "--out", str(tmp_path / "o.skillpack")],
        capsys,
    )
    _assert_clean_error(code, err)


def test_malformed_toml_pack_is_clean_error(tmp_path, author_key, capsys):  # A5#4
    src = tmp_path / "badtoml"
    (src / "substance").mkdir(parents=True)
    (src / "manifest.toml").write_text("this is = = not [[ toml", encoding="utf-8")
    code, _, err = _run(
        ["pack", str(src), "--key", str(author_key), "--created", "2026-06-13", "--out", str(tmp_path / "o.skillpack")],
        capsys,
    )
    _assert_clean_error(code, err)


def test_missing_artifact_file_is_clean_error(tmp_path, capsys):  # A5#5
    code, _, err = _run(["inspect", str(tmp_path / "nope.skillpack")], capsys)
    _assert_clean_error(code, err)


def test_malformed_keys_json_is_clean_error(example_pack, tmp_path, capsys):  # A5#6
    artifact, _ = example_pack
    bad = tmp_path / "bad.json"
    bad.write_text("{not valid json", encoding="utf-8")
    code, _, err = _run(
        ["open", str(artifact), "hardcoded_secret", "--accept-license", "--custodial-keys", str(bad)],
        capsys,
    )
    _assert_clean_error(code, err)
    assert "JSON" in err or "json" in err


def test_non_hex_custodial_key_is_clean_error(example_pack, tmp_path, capsys):  # A5#6 (hex variant)
    artifact, _ = example_pack
    bad = tmp_path / "nothex.json"
    bad.write_text(json.dumps({"secure-review-pack:hardcoded_secret": "nothexZZZZ"}), encoding="utf-8")
    code, _, err = _run(
        ["open", str(artifact), "hardcoded_secret", "--accept-license", "--custodial-keys", str(bad)],
        capsys,
    )
    _assert_clean_error(code, err)
    assert "hex" in err


def test_keygen_refuses_overwrite_without_force(tmp_path, capsys):  # A5#7
    keyfile = tmp_path / "k.key"
    code, _, _ = _run(["keygen", "--out", str(keyfile)], capsys)
    assert code == 0
    before = keyfile.read_text(encoding="utf-8")
    code, _, err = _run(["keygen", "--out", str(keyfile)], capsys)
    _assert_clean_error(code, err)
    assert "--force" in err
    # The existing key is untouched — the guard protects it.
    assert keyfile.read_text(encoding="utf-8") == before


def test_keygen_force_overwrites(tmp_path, capsys):  # A5#7 (force path)
    keyfile = tmp_path / "k.key"
    _run(["keygen", "--out", str(keyfile)], capsys)
    before = keyfile.read_text(encoding="utf-8")
    code, out, _ = _run(["keygen", "--out", str(keyfile), "--force"], capsys)
    assert code == 0
    assert "public key:" in out
    assert keyfile.read_text(encoding="utf-8") != before


def test_bad_created_date_is_clean_error(tmp_path, author_key, capsys):  # A5#9
    code, _, err = _run(
        ["pack", str(EXAMPLE), "--key", str(author_key), "--created", "2026-13-99", "--out", str(tmp_path / "o.skillpack")],
        capsys,
    )
    _assert_clean_error(code, err)
    assert "ISO" in err
    # Nothing was written: a bad date is caught before any signing/sealing.
    assert not (tmp_path / "o.skillpack").exists()


def test_non_iso_created_string_is_clean_error(tmp_path, author_key, capsys):  # A5#9
    # A free-form string that is neither a real ISO date nor the 'today' convenience token is a
    # clean error (kept distinct from the 'today' happy path below).
    code, _, err = _run(
        ["pack", str(EXAMPLE), "--key", str(author_key), "--created", "yesterday", "--out", str(tmp_path / "o.skillpack")],
        capsys,
    )
    _assert_clean_error(code, err)


def test_created_today_resolves_to_utc_date(tmp_path, author_key, capsys):
    # DX papercut (1): `--created today` is a convenience for "stamp with today's UTC date".
    # It must produce a valid pack whose manifest carries today's UTC ISO date verbatim. The flag
    # stays required (it is still passed explicitly) so build reproducibility is preserved.
    from datetime import datetime, timezone

    expected = datetime.now(timezone.utc).date().isoformat()
    artifact = tmp_path / "today.skillpack"
    code, _, err = _run(
        ["pack", str(EXAMPLE), "--key", str(author_key), "--created", "today", "--out", str(artifact)],
        capsys,
    )
    assert code == 0, err
    assert artifact.is_file()
    art = json.loads(artifact.read_text(encoding="utf-8"))
    # The signed manifest carries a real, zero-padded ISO date — the resolved token, not "today".
    assert art["manifest"]["created"] == expected
    # The literal token never leaks into the artifact.
    assert "today" not in art["manifest"]["created"]


def test_created_explicit_iso_still_works(tmp_path, author_key, capsys):
    # The convenience token is additive: an explicit ISO date is still honored verbatim and is
    # NOT overridden by today's date (build reproducibility — the author's date wins).
    artifact = tmp_path / "explicit.skillpack"
    code, _, err = _run(
        ["pack", str(EXAMPLE), "--key", str(author_key), "--created", "2025-01-02", "--out", str(artifact)],
        capsys,
    )
    assert code == 0, err
    art = json.loads(artifact.read_text(encoding="utf-8"))
    assert art["manifest"]["created"] == "2025-01-02"


def test_created_still_required(tmp_path, author_key, capsys):
    # The 'today' convenience must NOT make --created optional: omitting it is an argparse error
    # (exit 2), preserving the reserved decision that the date is always explicit.
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["pack", str(EXAMPLE), "--key", str(author_key), "--out", str(tmp_path / "o.skillpack")])
    assert excinfo.value.code != 0
    assert not (tmp_path / "o.skillpack").exists()


# --- validate: collects ALL problems in one dry run --------------------------

def _write_multi_problem_pack(root: Path) -> Path:
    src = root / "multi"
    (src / "substance").mkdir(parents=True)
    (src / "manifest.toml").write_text(
        """
[package]
name = "multi-problem-pack"
version = "0.1.0"
author = "Test"
interface = "interface.md"

[license]
spdx = "LicenseRef-x"
terms = "terms"

[interop]
example_guide = "x"
ghost_class = "y"

[class.example_guide]
tier = "signed"
custody = "bundled"
representations = ["verbatim", "bogus_rep"]

[class.bad_tier_class]
tier = "quantum"
custody = "none"

[class.missing_substance]
tier = "signed"
custody = "none"
""".lstrip(),
        encoding="utf-8",
    )
    (src / "interface.md").write_text("# multi\n", encoding="utf-8")
    (src / "substance" / "example_guide.md").write_text("# example\n", encoding="utf-8")
    (src / "substance" / "orphan_file.md").write_text("# orphan\n", encoding="utf-8")
    return src


def test_validate_collects_every_problem_in_one_pass(tmp_path, capsys):
    # The differentiator from `pack`, which dies at the first error: `validate` reports every
    # category — bad tier, tier/custody mismatch, bad representation, missing substance, orphan
    # substance file, undeclared interop — so the author fixes them in one edit cycle.
    src = _write_multi_problem_pack(tmp_path)
    code, _, err = _run(["validate", str(src)], capsys)
    _assert_clean_error(code, err)
    assert "unknown tier 'quantum'" in err
    assert "custody must be 'none'" in err
    assert "unknown representation 'bogus_rep'" in err
    assert "missing substance file substance/missing_substance.md" in err
    assert "orphan substance file substance/orphan_file.md" in err
    assert "interop maps undeclared class 'ghost_class'" in err
    # All distinct problems are surfaced together, not one-at-a-time.
    assert err.count(". ") >= 6


def test_validate_missing_dir_is_clean_error(tmp_path, capsys):
    code, _, err = _run(["validate", str(tmp_path / "does-not-exist")], capsys)
    _assert_clean_error(code, err)


def test_init_refuses_nonempty_dir(tmp_path, capsys):
    dest = tmp_path / "occupied"
    dest.mkdir()
    (dest / "something").write_text("x", encoding="utf-8")
    code, _, err = _run(["init", str(dest)], capsys)
    _assert_clean_error(code, err)
