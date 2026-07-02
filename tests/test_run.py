"""SEALED-EXECUTABLE toolchain tests: ``skillpack run`` opens a sealed *executable* class, runs
it, and returns ONLY the result — the source never reaches a consumer-visible surface.

The load-bearing test here is the firewall (:func:`test_source_never_reaches_consumer_output`):
a unique sentinel embedded in the sealed source must be absent from *every* consumer-visible
channel — the run result, the CLI stdout, and the CLI's ``error:`` line when the sealed code
raises (a leaking traceback would quote source lines). Everything else verifies that ``run``
still enforces the same open-time policy as ``open`` (license, custodial key) and the contract
(``executable`` representation required, JSON in / JSON out).

FIREWALL: all sealed source here is synthetic and contains only fake secrets — the sentinel
``sk-FAKE-0000`` and ``Jane Doe`` strings exist solely to be searched for and proven *absent*
from output. No real credentials or PII appear anywhere.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

import pytest

from skillpack import cli
from skillpack import loads
from skillpack.load import PolicyViolation
from skillpack.run import NotExecutable, run_class


# A sentinel that appears ONLY inside the sealed source. If this string shows up on any
# consumer-visible channel, the seal leaked. It is a fake key shape on purpose (firewall).
SENTINEL = "sk-FAKE-0000-secret-marker"

# A sealed function that returns a result derived from its input WITHOUT echoing the sentinel,
# so a correct result proves execution while the sentinel proves non-leak. The fake secret lives
# only in a comment + an unused constant, exercising "source present but never in the output".
ADDER_SOURCE = textwrap.dedent(
    f"""\
    # secret material used internally, never returned: {SENTINEL}
    _FAKE_API_KEY = "{SENTINEL}"  # synthetic, for leak-detection only

    def run(input: dict) -> dict:
        a = int(input.get("a", 0))
        b = int(input.get("b", 0))
        # The result deliberately does NOT contain the sentinel.
        return {{"sum": a + b, "used_secret": bool(_FAKE_API_KEY)}}
    """
)

# A sealed function that RAISES, with the sentinel in the message it raises. If the runner let a
# traceback or the raised message through, the sentinel would leak via the error path.
RAISER_SOURCE = textwrap.dedent(
    f"""\
    def run(input: dict) -> dict:
        # Jane Doe / SSN 000-00-0000 — synthetic PII, must never surface in any error output.
        raise RuntimeError("boom with secret {SENTINEL} and Jane Doe inside")
    """
)


def _write_pack_source(
    root: Path,
    *,
    tier: str,
    custody: str,
    source: str,
    license_required: bool = True,
) -> Path:
    """Author a one-class package source tree whose single class is executable + sealed at *tier*."""
    src = root / "src"
    (src / "substance").mkdir(parents=True)
    (src / "manifest.toml").write_text(
        textwrap.dedent(
            f"""\
            [package]
            name = "run-demo"
            version = "0.1.0"
            author = "Synthetic Test Author (demo)"
            interface = "interface.md"

            [license]
            spdx = "LicenseRef-skillpack-demo-proprietary"
            acceptance_required = {str(license_required).lower()}
            terms = \"\"\"
            Synthetic demonstration license for the sealed-executable test. Not legal advice.
            \"\"\"

            [class.calc]
            tier = "{tier}"
            custody = "{custody}"
            representations = ["executable"]
            license_acceptance_required = {str(license_required).lower()}
            log_access = true
            """
        ),
        encoding="utf-8",
    )
    (src / "interface.md").write_text(
        "# run-demo — interface\n\n- **`calc`** — a sealed computation over a JSON object.\n",
        encoding="utf-8",
    )
    (src / "substance" / "calc.md").write_text(source, encoding="utf-8")
    return src


def _run_cli(argv, capsys):
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def author_key(tmp_path, capsys):
    keyfile = tmp_path / "author.key"
    code = cli.main(["keygen", "--out", str(keyfile)])
    capsys.readouterr()
    assert code == 0
    return keyfile


def _pack(src: Path, key: Path, out: Path, capsys, custodial_out: Path | None = None):
    argv = ["pack", str(src), "--key", str(key), "--created", "2026-06-13", "--out", str(out)]
    if custodial_out is not None:
        argv += ["--custodial-out", str(custodial_out)]
    code, _, _ = _run_cli(argv, capsys)
    assert code == 0


# --- library round-trip ------------------------------------------------------

def test_run_class_returns_only_result_bundled_key(tmp_path, author_key, capsys):
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)

    loaded = loads(artifact.read_text(encoding="utf-8"), accept_license=True)
    result = run_class(loaded, "calc", {"a": 2, "b": 3})
    assert result == {"sum": 5, "used_secret": True}
    # Result carries no source.
    assert SENTINEL not in json.dumps(result)
    # The open was logged through the same gated path as `open`.
    assert len(loaded.access_log) == 1
    assert loaded.access_log[0]["class"] == "calc"


# --- the firewall: source must never reach a consumer-visible channel --------

def test_source_never_reaches_consumer_output(tmp_path, author_key, capsys):
    """The sealed source's sentinel must be absent from stdout AND from the error path."""
    # 1) A function that succeeds: the sentinel lives in its source but not its result.
    src_ok = _write_pack_source(tmp_path / "ok", tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    art_ok = tmp_path / "ok.skillpack"
    _pack(src_ok, author_key, art_ok, capsys)
    code, out, err = _run_cli(["run", str(art_ok), "calc", "--input", '{"a":4,"b":5}', "--accept-license"], capsys)
    assert code == 0
    assert json.loads(out) == {"sum": 9, "used_secret": True}
    assert SENTINEL not in out
    assert SENTINEL not in err  # nothing leaks on stderr (access-log notice only)

    # 2) A function that RAISES with the sentinel + fake PII in the message. The CLI must report a
    #    clean error WITHOUT the sentinel, the PII, or a traceback (which would quote source lines).
    src_bad = _write_pack_source(tmp_path / "bad", tier="bundled-key", custody="bundled", source=RAISER_SOURCE)
    art_bad = tmp_path / "bad.skillpack"
    _pack(src_bad, author_key, art_bad, capsys)
    code, out, err = _run_cli(["run", str(art_bad), "calc", "--input", "{}", "--accept-license"], capsys)
    assert code != 0
    combined = out + err
    assert SENTINEL not in combined, "sealed source leaked through the error path"
    assert "Jane Doe" not in combined and "000-00-0000" not in combined, "synthetic PII leaked"
    assert "Traceback (most recent call last)" not in err, "a traceback would quote sealed source"
    # The error is still informative: it names the exception type without quoting source.
    assert "error:" in err
    assert "RuntimeError" in err


def test_artifact_on_disk_does_not_expose_executable_source(tmp_path, author_key, capsys):
    """A sealed executable class is ciphertext in the artifact file — the sentinel is not in it."""
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)
    raw = artifact.read_text(encoding="utf-8")
    assert SENTINEL not in raw
    assert raw[raw.index('"calc"'):]  # class present
    entry = json.loads(raw)["substance"]["calc"]
    assert entry["sealed"] is True and "ciphertext" in entry


# --- policy is still enforced (run is `open`, then execute) ------------------

def test_run_requires_license_acceptance(tmp_path, author_key, capsys):
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)
    # No --accept-license: the gate the run path inherits from verbatim() must reject the open.
    code, out, err = _run_cli(["run", str(artifact), "calc", "--input", "{}"], capsys)
    assert code != 0
    assert "license" in err.lower()
    assert SENTINEL not in (out + err)


def test_run_custodial_requires_key(tmp_path, author_key, capsys):
    src = _write_pack_source(tmp_path, tier="custodial", custody="author", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    keys = tmp_path / "keys.json"
    _pack(src, author_key, artifact, capsys, custodial_out=keys)

    # Without the custodial key file: open is denied, so run cannot execute.
    code, out, err = _run_cli(["run", str(artifact), "calc", "--input", "{}", "--accept-license"], capsys)
    assert code != 0
    assert SENTINEL not in (out + err)

    # With the custodial key file: it runs and returns only the result.
    code, out, err = _run_cli(
        ["run", str(artifact), "calc", "--input", '{"a":1,"b":1}', "--accept-license", "--custodial-keys", str(keys)],
        capsys,
    )
    assert code == 0
    assert json.loads(out) == {"sum": 2, "used_secret": True}
    assert SENTINEL not in out


def test_run_rejects_non_executable_class(tmp_path, author_key, capsys):
    # A class declared verbatim-only must not be runnable.
    src = tmp_path / "src"
    (src / "substance").mkdir(parents=True)
    (src / "manifest.toml").write_text(
        textwrap.dedent(
            """\
            [package]
            name = "noexec"
            author = "Synthetic Test Author (demo)"
            interface = "interface.md"
            [license]
            spdx = "LicenseRef-x"
            acceptance_required = false
            terms = "x"
            [class.note]
            tier = "signed"
            custody = "none"
            representations = ["verbatim"]
            license_acceptance_required = false
            log_access = false
            """
        ),
        encoding="utf-8",
    )
    (src / "interface.md").write_text("- **`note`** — plain text.\n", encoding="utf-8")
    (src / "substance" / "note.md").write_text("just prose, not code\n", encoding="utf-8")
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)

    loaded = loads(artifact.read_text(encoding="utf-8"))
    with pytest.raises(NotExecutable):
        run_class(loaded, "note", {})
    # And via the CLI: clean error, non-zero.
    code, out, err = _run_cli(["run", str(artifact), "note", "--input", "{}"], capsys)
    assert code != 0
    assert "not declared executable" in err


def test_run_bad_input_is_clean_error(tmp_path, author_key, capsys):
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)
    # Non-JSON input -> clean error, no traceback, no source.
    code, out, err = _run_cli(["run", str(artifact), "calc", "--input", "not json", "--accept-license"], capsys)
    assert code != 0
    assert "error:" in err and "Traceback" not in err
    # A bare JSON value (not an object) is rejected too.
    code, out, err = _run_cli(["run", str(artifact), "calc", "--input", "42", "--accept-license"], capsys)
    assert code != 0
    assert "object" in err.lower()


def test_run_default_input_is_empty_object(tmp_path, author_key, capsys):
    # No --input: defaults to {} so a zero-arg sealed function still runs.
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)
    code, out, _ = _run_cli(["run", str(artifact), "calc", "--accept-license"], capsys)
    assert code == 0
    assert json.loads(out) == {"sum": 0, "used_secret": True}


def test_run_input_file_and_stdin(tmp_path, author_key, capsys, monkeypatch):
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)
    # --input-file from a real file.
    inp = tmp_path / "in.json"
    inp.write_text('{"a": 10, "b": 20}', encoding="utf-8")
    code, out, _ = _run_cli(["run", str(artifact), "calc", "--input-file", str(inp), "--accept-license"], capsys)
    assert code == 0
    assert json.loads(out) == {"sum": 30, "used_secret": True}

    # --input and --input-file together is rejected.
    code, _, err = _run_cli(
        ["run", str(artifact), "calc", "--input", "{}", "--input-file", str(inp), "--accept-license"], capsys
    )
    assert code != 0
    assert "at most one" in err


# --- representation gate: executable-only substance is never servable as text ----------------
#
# Regression for a real leak: `emit-skill-bundle` used to inline the sealed SOURCE of an
# executable-only class into SKILL.md as if it were a text guide, because verbatim() never
# consulted the class's declared representations. The gate lives in the load layer so every
# text surface — `open`, both emitters, and anything written later — is covered at once.

def test_verbatim_refuses_executable_only_class(tmp_path, author_key, capsys):
    """A class without "verbatim" in its representations cannot be opened as text at all."""
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)

    loaded = loads(artifact.read_text(encoding="utf-8"), accept_license=True)
    with pytest.raises(PolicyViolation):
        loaded.verbatim("calc")
    # ...while the declared executable representation still runs.
    assert run_class(loaded, "calc", {"a": 1, "b": 1}) == {"sum": 2, "used_secret": True}


def test_open_cli_refuses_executable_only_class(tmp_path, author_key, capsys):
    """`skillpack open` on an executable-only class errors, source-free, pointing at `run`."""
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)
    code, out, err = _run_cli(["open", str(artifact), "calc", "--accept-license"], capsys)
    assert code != 0
    assert SENTINEL not in (out + err)
    assert "skillpack run" in (out + err)


def test_skill_bundle_never_inlines_executable_source(tmp_path, author_key, capsys):
    """The bundle carries an invocation note for an executable-only class — never its source."""
    src = _write_pack_source(tmp_path, tier="bundled-key", custody="bundled", source=ADDER_SOURCE)
    artifact = tmp_path / "p.skillpack"
    _pack(src, author_key, artifact, capsys)
    code, out, _ = _run_cli(["emit-skill-bundle", str(artifact), "--accept-license"], capsys)
    assert code == 0
    assert SENTINEL not in out, "sealed executable source leaked into the skill bundle"
    assert "skillpack run" in out  # the affirmative invocation note
