"""Command-line interface for skillpack.

    skillpack keygen            --out author.key [--force]
    skillpack pubkey  author.key
    skillpack init    DEST_DIR  [--name NAME] [--author AUTHOR] [--empty]
    skillpack validate SRC_DIR
    skillpack pack    SRC_DIR   --key author.key --created 2026-06-13 \
                                --out pack.skillpack [--custodial-out keys.json]
    skillpack inspect pack.skillpack
    skillpack diff    pack_a.skillpack pack_b.skillpack [--json]
    skillpack open    pack.skillpack CLASS [--accept-license] [--custodial-keys keys.json]
    skillpack run     pack.skillpack CLASS [--input '{"x":1}' | --input-file in.json] \
                                [--accept-license] [--custodial-keys keys.json]
    skillpack emit-vet-guides pack.skillpack [--accept-license] [--mode replace] \
                                [--custodial-keys keys.json] [--out guides.toml]
    skillpack emit-skill-bundle pack.skillpack [--accept-license] \
                                [--custodial-keys keys.json] [--out SKILL.md]

``init`` scaffolds a minimal, valid package source tree; ``validate`` collects *every*
authoring problem in a source tree in one dry run (no signing, no output) so an author fixes
them in a single pass. ``inspect`` shows only the always-open surface (manifest, interface,
derived) after verifying the signature. ``open`` and ``emit-vet-guides`` cross the gate and
need ``--accept-license`` (and, for custodial classes, the key file produced at pack time).

Error discipline: every *user-triggerable* failure — a missing file, a malformed pack
directory, a wrong key, a nonexistent class, bad keys JSON — is reported as a single
``error: ...`` line on stderr with a non-zero exit code. A raw traceback from the CLI means an
internal bug, not bad user input; see :func:`main`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tomllib
from datetime import date, datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import crypto
from . import diff as diff_mod
from .adapters import skill_bundle as skill_bundle_adapter
from .adapters import vet as vet_adapter
from .load import SkillpackError, loads
from .pack import pack, write_artifact
from .policy import Custody, Tier
from .run import run_class


class CLIError(SkillpackError):
    """A user-facing error raised by the CLI layer itself (validation, overwrite guard, etc.).

    It is a ``SkillpackError`` so the existing error funnel in :func:`main` catches it uniformly
    alongside library errors and prints a clean ``error: ...`` line.
    """


def _read_text(path: str) -> str:
    return Path(path).read_text(encoding="utf-8")


def _make_key_provider(keys_path: str | None):
    if not keys_path:
        return None
    try:
        keys: dict[str, str] = json.loads(Path(keys_path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise CLIError(f"custodial keys file {keys_path!r} is not valid JSON: {e}") from e
    if not isinstance(keys, dict):
        raise CLIError(f"custodial keys file {keys_path!r} must be a JSON object of key_id -> hex")

    def provider(ctx: dict) -> bytes | None:
        key_hex = keys.get(ctx.get("key_id"))
        if key_hex is None:
            return None
        try:
            return bytes.fromhex(key_hex)
        except (ValueError, TypeError) as e:
            raise CLIError(
                f"custodial key for {ctx.get('key_id')!r} in {keys_path!r} is not valid hex: {e}"
            ) from e

    return provider


def _write_secret(path: str, contents: str) -> None:
    """Write key material with owner-only permissions (demo-grade; use a KMS for real keys)."""
    p = Path(path)
    p.write_text(contents, encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


#: The one convenience token ``--created`` accepts besides an explicit ISO date. It resolves to
#: today's date in UTC at pack time. ``--created`` stays *required* — build reproducibility means
#: the date is always an explicit decision, never an implicit default; ``today`` is just a
#: shorthand for "stamp it with today's UTC date" that saves the author from typing the date out.
_CREATED_TODAY = "today"


def _resolve_created(value: str) -> str:
    """Resolve a ``--created`` value to a real ISO calendar date (YYYY-MM-DD).

    Two forms are accepted: an explicit zero-padded ISO date, or the convenience token ``today``
    (resolved to *today's UTC date*). Everything else is rejected — the date is signed into the
    artifact, so a typo ('2026-13-01', '6/13/26') would be locked in immutably. We deliberately
    resolve ``today`` against UTC (not the local clock) so the same command run from two
    timezones stamps the same date, matching the rest of the format's UTC convention.

    ``date.fromisoformat`` accepts only a real, zero-padded calendar date, which is exactly the
    contract the format documents.
    """
    if value == _CREATED_TODAY:
        return datetime.now(timezone.utc).date().isoformat()
    try:
        date.fromisoformat(value)
    except ValueError as e:
        raise CLIError(
            f"--created {value!r} is not an ISO calendar date (expected YYYY-MM-DD, e.g. "
            f"2026-06-13) or the convenience token 'today': {e}"
        ) from e
    return value


def cmd_keygen(args) -> int:
    out = Path(args.out)
    if out.exists() and not args.force:
        raise CLIError(
            f"refusing to overwrite existing key file {args.out!r}; "
            f"pass --force to replace it (this destroys the old signing key irrecoverably)"
        )
    sk = crypto.generate_signing_key()
    _write_secret(args.out, crypto.private_key_hex(sk) + "\n")
    print(f"wrote private signing key -> {args.out} (mode 0600)")
    print(f"public key: {crypto.public_key_hex(sk)}")
    print(f"fingerprint: {crypto.fingerprint(crypto.public_key_hex(sk))}  (pin this with --expect-key)")
    return 0


def cmd_pubkey(args) -> int:
    """Print the full 64-char hex public key derived from a signing key file.

    ``inspect`` and ``keygen`` only surface the short *fingerprint* (``ed25519:<16 hex>``), which
    is fine for eyeballing but is NOT the value ``--expect-key`` pins against — that pin requires
    the full public key hex. ``keygen`` prints the full key once at generation, but if the author
    kept only the private key file, this command recovers the public key from it so the
    ``--expect-key`` value is never lost. Output is exactly the 64-char hex on stdout (no prefix,
    no fingerprint) so it can be captured straight into a variable or ``--expect-key``.
    """
    sk = crypto.signing_key_from_hex(Path(args.keyfile).read_text(encoding="utf-8"))
    print(crypto.public_key_hex(sk))
    return 0


def cmd_pack(args) -> int:
    created = _resolve_created(args.created)
    sk = crypto.signing_key_from_hex(Path(args.key).read_text(encoding="utf-8"))
    result = pack(args.src, sk, created=created)
    write_artifact(result.artifact, args.out)
    print(f"packed '{result.artifact['manifest']['name']}' -> {args.out}")
    if result.custodial_keys:
        if not args.custodial_out:
            print(
                "WARNING: package has custodial classes but no --custodial-out given; "
                "their keys were discarded and cannot be recovered.",
                file=sys.stderr,
            )
        else:
            # Map class -> key_id -> key, the shape a key_provider expects.
            by_key_id = {f"{result.artifact['manifest']['name']}:{cls}": k for cls, k in result.custodial_keys.items()}
            _write_secret(args.custodial_out, json.dumps(by_key_id, indent=2) + "\n")
            print(f"wrote {len(by_key_id)} custodial key(s) -> {args.custodial_out} (mode 0600; give to the custodian, not the package)")
    return 0


def cmd_inspect(args) -> int:
    loaded = loads(_read_text(args.pack), expect_public_key=args.expect_key)
    m = loaded.artifact["manifest"]
    # version is optional: show "v<x>" when present, else mark the pack unversioned.
    ver = f"v{m['version']}" if m.get("version") else "(unversioned)"
    print(f"# {m['name']}  {ver}  by {m['author']}  ({m['created']})")
    print(f"license: {m['license']['spdx']} (acceptance_required={m['license']['acceptance_required']})")
    if loaded.provenance_pinned:
        print(f"signature: integrity OK + provenance VERIFIED against pinned key {loaded.signer_fingerprint}\n")
    else:
        print(
            f"signature: integrity OK (self-signed by {loaded.signer_fingerprint}; "
            "this proves the package is unmodified, NOT who authored it — pass --expect-key to verify provenance)\n"
        )
    print("## interface\n" + loaded.interface().rstrip() + "\n")
    print("## classes")
    for c in m["classes"]:
        reps = ",".join(c["representations"])
        print(f"  - {c['name']:<20} tier={c['tier']:<11} custody={c['custody']:<8} reps=[{reps}]")
        if c["name"] in loaded.artifact["derived"]:
            d = loaded.derived(c["name"])
            print(f"      derived (open): {d['summary'][:70]}")
    if m.get("interop"):
        print("\n## interop (class -> vet issue code)")
        for cls, code in m["interop"].items():
            print(f"  {cls} -> {code}")
    return 0


def cmd_diff(args) -> int:
    """Report how PACK_B differs from PACK_A using only their always-open manifest surface.

    Both packs are loaded through ``loads`` first, so each signature is verified before anything
    is compared (a tampered pack fails here, not in the diff). The diff itself never reads either
    pack's ``substance`` blob: cleartext policy fields are shown verbatim, but a class's substance
    is reported only as a changed/unchanged flag derived from the signed one-way digest — never
    the bytes. This is true for sealed and cleartext classes alike.
    """
    a = loads(_read_text(args.pack_a)).artifact
    b = loads(_read_text(args.pack_b)).artifact
    result = diff_mod.diff(a, b)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(
            diff_mod.render_text(
                result,
                name_a=a["manifest"]["name"],
                name_b=b["manifest"]["name"],
            ).rstrip()
        )
    return 0


def _persist_log(loaded, log_path) -> None:
    if not log_path:
        return
    n = loaded.write_access_log(log_path)
    print(f"# wrote {n} access-log entr{'y' if n == 1 else 'ies'} -> {log_path}", file=sys.stderr)


def _emit(rendered: str, out_path: str | None) -> None:
    """Deliver an emitter's rendered text to ``--out`` (a file) or, by default, stdout.

    stdout stays the default so existing pipelines (``skillpack emit-… > file``) are unchanged.
    Passing ``--out`` writes the rendered artifact straight to disk and prints only a short
    confirmation to *stderr*, leaving stdout empty — so when the same invocation also emits an
    access-log notice or is wrapped by a status check, the machine-consumed file is never
    interleaved with that human-facing chatter (the stdout/status-corruption papercut). We write
    exactly the rendered bytes (one trailing newline as produced) with no extra framing.
    """
    if out_path is None:
        print(rendered)
        return
    text = rendered if rendered.endswith("\n") else rendered + "\n"
    Path(out_path).write_text(text, encoding="utf-8")
    print(f"# wrote {len(text)} bytes -> {out_path}", file=sys.stderr)


def cmd_open(args) -> int:
    loaded = loads(
        _read_text(args.pack),
        accept_license=args.accept_license,
        key_provider=_make_key_provider(args.custodial_keys),
        expect_public_key=args.expect_key,
    )
    if args.cls not in loaded.class_names():
        raise CLIError(
            f"no such class {args.cls!r} in package {loaded.name!r}; "
            f"available classes: {', '.join(loaded.class_names())}"
        )
    print(loaded.verbatim(args.cls))
    _persist_log(loaded, args.log)
    return 0


def _resolve_run_input(args) -> dict:
    """Resolve the ``run`` payload from ``--input`` (JSON string) or ``--input-file`` (path).

    Exactly one source is used. ``--input`` takes an inline JSON object; ``--input-file`` reads it
    from a file (``-`` reads stdin). Default — neither given — is the empty object ``{}`` so a
    zero-argument sealed function runs without ceremony. The payload must be a JSON *object*
    (dict), because the sealed contract is ``run(input: dict) -> dict``.
    """
    if args.input is not None and args.input_file is not None:
        raise CLIError("pass at most one of --input / --input-file, not both")
    if args.input is not None:
        raw = args.input
    elif args.input_file is not None:
        raw = sys.stdin.read() if args.input_file == "-" else _read_text(args.input_file)
    else:
        return {}
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as e:
        raise CLIError(f"--input is not valid JSON: {e}") from e
    if not isinstance(payload, dict):
        raise CLIError("--input must be a JSON object (e.g. '{\"x\": 1}'), not a bare value or list")
    return payload


def cmd_run(args) -> int:
    """Open a sealed *executable* class, run it on the input, print ONLY the JSON result.

    The sealed source is decrypted through the same gate as ``open`` (signature, license,
    custodial key, AAD binding, access logging), executed in an isolated subprocess, and
    discarded. The source never reaches stdout: this command prints exactly the JSON result the
    sealed ``run(input)`` returns. Any failure is a clean, source-free ``error:`` line (see
    :class:`~skillpack.run.RunError`), never a traceback that could quote the protected code.
    """
    loaded = loads(
        _read_text(args.pack),
        accept_license=args.accept_license,
        key_provider=_make_key_provider(args.custodial_keys),
        expect_public_key=args.expect_key,
    )
    payload = _resolve_run_input(args)
    result = run_class(loaded, args.cls, payload)
    # Only the JSON result on stdout. The access-log notice (if any) goes to stderr via _persist_log,
    # keeping stdout a clean, machine-consumable single JSON document.
    print(json.dumps(result, ensure_ascii=False))
    _persist_log(loaded, args.log)
    return 0


def cmd_emit_vet_guides(args) -> int:
    loaded = loads(
        _read_text(args.pack),
        accept_license=args.accept_license,
        key_provider=_make_key_provider(args.custodial_keys),
        expect_public_key=args.expect_key,
    )
    _emit(vet_adapter.to_guides_toml(loaded, mode=args.mode), args.out)
    _persist_log(loaded, args.log)
    return 0


def cmd_emit_skill_bundle(args) -> int:
    loaded = loads(
        _read_text(args.pack),
        accept_license=args.accept_license,
        key_provider=_make_key_provider(args.custodial_keys),
        expect_public_key=args.expect_key,
    )
    _emit(skill_bundle_adapter.to_skill_bundle(loaded), args.out)
    _persist_log(loaded, args.log)
    return 0


# --- authoring tools ---------------------------------------------------------

#: Known representation names a class may carry. Used only by ``validate`` to flag typos.
#: ``executable`` marks a class whose (typically sealed) substance is Python source defining a
#: ``run(input: dict) -> dict`` entry point, opened and executed by ``skillpack run`` without the
#: source ever reaching the consumer. It is independent of ``verbatim``/``derived``: a class may
#: be runnable, openable as text, routable, or any combination — the author decides per class.
_KNOWN_REPRESENTATIONS = frozenset({"verbatim", "derived", "executable"})


def _collect_validation_problems(src: Path) -> list[str]:
    """Inspect a *source tree* (not an artifact) and return every authoring problem found.

    This is a static, side-effect-free audit run *before* packing: it never signs, seals, or
    writes anything. It deliberately gathers *all* problems in one pass — a missing substance
    file, an orphan ``substance/*.md`` with no class, a bad/typo'd tier, a tier/custody
    contradiction, an interop entry pointing at a class that does not exist — so an author can
    fix them in a single edit cycle instead of rerunning ``pack`` once per error.
    """
    problems: list[str] = []

    if not src.exists():
        return [f"source directory {str(src)!r} does not exist"]
    if not src.is_dir():
        return [f"source path {str(src)!r} is not a directory"]

    manifest_path = src / "manifest.toml"
    if not manifest_path.is_file():
        return [f"missing manifest.toml in {str(src)!r}"]
    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        return [f"manifest.toml is not valid TOML: {e}"]

    # [package] table + interface file.
    pkg = data.get("package")
    if not isinstance(pkg, dict):
        problems.append("manifest.toml is missing the [package] table")
        pkg = {}
    for required in ("name", "author"):
        if required not in pkg:
            problems.append(f"[package] is missing required key {required!r}")
    # version is OPTIONAL — a pack may be unversioned — so its absence is not a problem.
    interface_name = pkg.get("interface", "interface.md")
    if not (src / interface_name).is_file():
        problems.append(f"declared interface file {interface_name!r} not found")

    # [license] table.
    lic = data.get("license")
    if not isinstance(lic, dict):
        problems.append("manifest.toml is missing the [license] table")
        lic = {}
    else:
        for required in ("spdx", "terms"):
            if required not in lic:
                problems.append(f"[license] is missing required key {required!r}")

    # [class.*] tables (minus the reserved [class.defaults]).
    raw_classes = dict(data.get("class", {}))
    defaults = raw_classes.pop("defaults", {})
    if not isinstance(defaults, dict):
        problems.append("[class.defaults] must be a table")
        defaults = {}
    if not raw_classes:
        problems.append("manifest declares no [class.*] tables")

    declared_classes: set[str] = set()
    substance_dir = src / "substance"
    for name in sorted(raw_classes):
        table = raw_classes[name]
        if not isinstance(table, dict):
            problems.append(f"class {name!r}: [class.{name}] must be a table")
            continue
        declared_classes.add(name)
        merged = {**defaults, **table}

        # Tier / custody legality (mirrors ClassPolicy.validate, but collected not raised).
        tier_val = merged.get("tier")
        if tier_val is None:
            problems.append(f"class {name!r}: missing required 'tier'")
            tier = None
        else:
            try:
                tier = Tier(tier_val)
            except ValueError:
                valid = ", ".join(t.value for t in Tier)
                problems.append(f"class {name!r}: unknown tier {tier_val!r} (valid: {valid})")
                tier = None
        custody_val = merged.get("custody", "none")
        try:
            custody = Custody(custody_val)
        except ValueError:
            valid = ", ".join(c.value for c in Custody)
            problems.append(f"class {name!r}: unknown custody {custody_val!r} (valid: {valid})")
            custody = None

        if tier is not None and custody is not None:
            if tier is Tier.SIGNED and custody is not Custody.NONE:
                problems.append(
                    f"class {name!r}: tier 'signed' is unsealed, so custody must be 'none' (got {custody.value!r})"
                )
            if tier in (Tier.BUNDLED_KEY, Tier.CUSTODIAL) and custody is Custody.NONE:
                problems.append(f"class {name!r}: sealed tier {tier.value!r} requires a non-'none' custody")
            if tier is Tier.BUNDLED_KEY and custody is not Custody.BUNDLED:
                problems.append(
                    f"class {name!r}: tier 'bundled-key' implies custody 'bundled' (got {custody.value!r})"
                )
            # A custodial class's substance is key-gated, so it may not opt its open routing view
            # into the emphasis-leaking salience-ranked index (mirrors ClassPolicy.validate).
            if tier is Tier.CUSTODIAL and bool(merged.get("derived_verbatim", False)):
                problems.append(
                    f"class {name!r}: derived_verbatim is forbidden on the custodial tier — a "
                    f"custodial class's open routing view must stay lossy (coarse category "
                    f"buckets only). Set derived_verbatim = false or move the class off custodial."
                )

        # Representations sanity (typo guard).
        reps = merged.get("representations", ["verbatim"])
        if not isinstance(reps, list):
            problems.append(f"class {name!r}: 'representations' must be a list")
        else:
            for rep in reps:
                if rep not in _KNOWN_REPRESENTATIONS:
                    valid = ", ".join(sorted(_KNOWN_REPRESENTATIONS))
                    problems.append(f"class {name!r}: unknown representation {rep!r} (valid: {valid})")

        # Substance file must exist for every declared class.
        if not (substance_dir / f"{name}.md").is_file():
            problems.append(f"class {name!r}: missing substance file substance/{name}.md")

    # Orphan substance files: a substance/*.md with no matching [class.*] is dead weight that
    # ships nothing — flag it so the author either declares it or deletes it.
    if substance_dir.is_dir():
        for md in sorted(substance_dir.glob("*.md")):
            if md.stem not in declared_classes:
                problems.append(
                    f"orphan substance file substance/{md.name} has no matching [class.{md.stem}] (it will not be packed)"
                )

    # Interop must address declared classes only (an undeclared mapping is a silent no-op).
    interop = data.get("interop", {})
    if not isinstance(interop, dict):
        problems.append("[interop] must be a table of class -> issue-code")
    else:
        for cls in sorted(interop):
            if cls not in declared_classes:
                problems.append(
                    f"interop maps undeclared class {cls!r} -> {interop[cls]!r}; declare [class.{cls}] or drop the mapping"
                )

    return problems


# Mechanism-bearing verbs whose presence in a *custodial* class's interface précis suggests the
# entry is spelling out HOW the protected guide works rather than naming WHAT category it covers.
# The interface is an always-open channel, so a custodial class whose précis describes its method
# leaks through a surface the seal never touches (Finding S1). This list is a heuristic, not a
# parser — it flags candidates for human review, it does not block packing.
_MECHANISM_VERBS = frozenset(
    """
    compute computes computing hash hashes hashing derive derives deriving seal seals sealing
    encrypt encrypts encrypting decrypt decrypts decrypting sign signs signing concatenate
    concatenates parse parses parsing compare compares comparing flag flags flagging check
    checks checking detect detects detecting scan scans scanning match matches matching
    require requires requiring reject rejects rejecting normalize normalizes validate validates
    iterate iterates split splits join joins encode encodes decode decodes apply applies
    """.split()
)
#: A custodial interface précis longer than this many words reads as a how-to, not a category
#: label — long enough to carry the mechanism. Tuned so a one-line "category only" entry passes.
_INTERFACE_PRECIS_MAX_WORDS = 25


def _interface_precis_for(interface_text: str, class_name: str) -> str | None:
    """Best-effort extraction of the interface précis line(s) describing *class_name*.

    The convention (see the bundled example and ``init`` scaffold) is a bullet of the shape
    ``- **`class_name`** — one-line description``. We pull the description that follows the
    class's own backticked name on its bullet so the heuristic scores the *prose about this
    class*, not the whole interface. Returns ``None`` when no such line is found.
    """
    needle = f"`{class_name}`"
    for raw in interface_text.splitlines():
        line = raw.strip()
        if line.startswith(("-", "*")) and needle in line:
            # Strip everything up to and including the class name + any dash/colon separator.
            tail = line.split(needle, 1)[1]
            return tail.lstrip(" *—-:–").strip()
    return None


def _collect_interface_warnings(src: Path) -> list[str]:
    """Non-blocking advisories: a *custodial* class whose interface précis reads like a mechanism.

    The interface is always open in every tier, so it is a separate channel from the sealed
    substance. If a custodial class's précis is long, imperative, or mechanism-bearing, it can
    spell out the very method the custodial seal was meant to gate (Finding S1). We surface a
    WARNING — never a hard error — advising the author to state the *category* only, never the
    mechanism. Heuristic and deliberately conservative: long OR mechanism-verb-bearing prose.
    """
    warnings: list[str] = []
    manifest_path = src / "manifest.toml"
    if not manifest_path.is_file():
        return warnings
    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return warnings  # a TOML error is already reported as a hard problem elsewhere

    pkg = data.get("package", {}) if isinstance(data.get("package"), dict) else {}
    interface_name = pkg.get("interface", "interface.md")
    interface_file = src / interface_name
    if not interface_file.is_file():
        return warnings
    interface_text = interface_file.read_text(encoding="utf-8")

    raw_classes = dict(data.get("class", {}))
    defaults = raw_classes.pop("defaults", {})
    defaults = defaults if isinstance(defaults, dict) else {}
    for name in sorted(raw_classes):
        table = raw_classes[name]
        if not isinstance(table, dict):
            continue
        merged = {**defaults, **table}
        if merged.get("tier") != Tier.CUSTODIAL.value:
            continue  # the always-open interface only re-exposes a class the seal otherwise gates
        precis = _interface_precis_for(interface_text, name)
        if not precis:
            continue
        words = re.findall(r"[a-zA-Z][a-zA-Z\-]*", precis.lower())
        too_long = len(words) > _INTERFACE_PRECIS_MAX_WORDS
        mechanism = sorted(set(words) & _MECHANISM_VERBS)
        if too_long or mechanism:
            reason = []
            if too_long:
                reason.append(f"long ({len(words)} words)")
            if mechanism:
                reason.append(f"mechanism-bearing (e.g. {', '.join(mechanism[:3])})")
            warnings.append(
                f"custodial class {name!r}: interface précis looks {' and '.join(reason)}. "
                f"Custodial interface entries should state the CATEGORY only, never the "
                f"mechanism — the interface is always open, so describing how this class works "
                f"re-exposes substance the custodial seal was meant to gate."
            )
    return warnings


def _class_represented_in_interface(interface_text: str, class_name: str) -> bool:
    """True iff *class_name* is surfaced anywhere in the interface text.

    The always-open interface is what an agent reads to decide whether a class is relevant
    *without* opening its substance. A declared class that the interface never names is invisible
    to routing — discovery drift. We treat the class as represented if either the bullet
    convention names it (``- **`class_name`** — …``, detected by :func:`_interface_precis_for`)
    or its backticked identifier appears anywhere in the prose, so a non-bullet mention still
    counts. The check is on the *backticked* name to avoid a false positive from an unrelated
    English word that merely coincides with the identifier.
    """
    if _interface_precis_for(interface_text, class_name) is not None:
        return True
    return f"`{class_name}`" in interface_text


def _collect_strict_warnings(src: Path) -> list[str]:
    """``--strict`` advisories: a declared ``[class.*]`` not represented in interface.md (drift).

    This is the strict-mode complement to the always-on S1 custodial-interface advisory. S1 flags
    a class that IS in the interface but whose précis over-describes its mechanism; this flags a
    class that is MISSING from the interface entirely, so an agent can never route to it. The two
    are mutually exclusive per class (absent vs present-but-leaky), so emitting both under
    ``--strict`` never double-warns about the same class — see :func:`cmd_validate`, which folds
    the S1 set in with these. Strict warnings, like S1, are advisory only and never fail validate.
    """
    warnings: list[str] = []
    manifest_path = src / "manifest.toml"
    if not manifest_path.is_file():
        return warnings
    try:
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError:
        return warnings  # a TOML error is already reported as a hard problem elsewhere

    pkg = data.get("package", {}) if isinstance(data.get("package"), dict) else {}
    interface_name = pkg.get("interface", "interface.md")
    interface_file = src / interface_name
    if not interface_file.is_file():
        return warnings  # a missing interface is already a hard problem
    interface_text = interface_file.read_text(encoding="utf-8")

    raw_classes = dict(data.get("class", {}))
    raw_classes.pop("defaults", None)
    for name in sorted(raw_classes):
        if not isinstance(raw_classes[name], dict):
            continue
        if not _class_represented_in_interface(interface_text, name):
            warnings.append(
                f"class {name!r} is declared in the manifest but not represented in "
                f"{interface_name} — the always-open interface never names it, so an agent "
                f"cannot route to this class. Add a bullet (e.g. \"- **`{name}`** — …\") "
                f"describing its category."
            )
    return warnings


def cmd_validate(args) -> int:
    src = Path(args.src)
    problems = _collect_validation_problems(src)
    # The S1 custodial-interface advisory always runs (default + strict). In strict mode we fold
    # in the class/interface drift advisories — a class absent from the interface. The two sets are
    # per-class disjoint (S1 = present-but-leaky, drift = absent), so folding never double-warns.
    warnings = _collect_interface_warnings(src)
    if args.strict:
        warnings = warnings + _collect_strict_warnings(src)
    if not problems:
        print(f"ok: {str(src)!r} is a valid package source ({_count_classes(src)} class(es))")
        _emit_validation_warnings(warnings)
        return 0
    # Lead with the same ``error:`` prefix every other failure uses, so a caller can detect a
    # failed validation by the one uniform marker; the numbered list is the per-problem detail.
    print(f"error: found {len(problems)} problem(s) in {str(src)!r}:", file=sys.stderr)
    for i, p in enumerate(problems, 1):
        print(f"  {i}. {p}", file=sys.stderr)
    _emit_validation_warnings(warnings)
    return 1


def _emit_validation_warnings(warnings: list[str]) -> None:
    """Print non-blocking advisories on stderr with a ``warning:`` marker (never affects exit)."""
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)


def _count_classes(src: Path) -> int:
    data = tomllib.loads((src / "manifest.toml").read_text(encoding="utf-8"))
    raw = dict(data.get("class", {}))
    raw.pop("defaults", None)
    return len(raw)


_INIT_MANIFEST = """\
[package]
name = "{name}"
version = "0.1.0"
author = "{author}"
interface = "interface.md"

[license]
spdx = "LicenseRef-skillpack-proprietary"
acceptance_required = true
terms = \"\"\"
Replace this with your real license terms. The substance of this package is licensed for use
by an AI agent on behalf of a license holder; it may not be redistributed verbatim.
\"\"\"

# One [class.<name>] table per unit of substance, with its three independent policy knobs.
# 'signed' = cleartext-but-signed (attribution, not confidentiality). See README.
[class.example_guide]
tier = "signed"
custody = "none"
representations = ["verbatim", "derived"]
license_acceptance_required = true
log_access = true
"""

_INIT_INTERFACE = """\
# {name} — interface

This is the always-open face of the package. It stays cleartext in every protection tier so
discovery, audit, and routing keep working even when the substance is sealed.

## What this pack does

Describe, in plain language, what each class of substance is for so an agent can decide whether
it is relevant — without reading the protected substance itself.

- **`example_guide`** — replace this with a one-line description of the guide.
"""

_INIT_SUBSTANCE = """\
# Guide: example_guide

Replace this file with the actual substance of the guide. This is the protected content a
licensed loader opens; an author authors it by hand.
"""


# --- --empty scaffold --------------------------------------------------------
# The default scaffold ships a generically-named ``example_guide`` placeholder the author is
# expected to delete. A multi-class author who forgets to delete it — or deletes the [class.*]
# table but not the substance file, or vice versa — hits a missing-substance / orphan error. The
# ``--empty`` scaffold avoids that whole class of papercut: it seeds a single *real* starter class
# named after the pack itself (no throwaway placeholder to clean up), so the tree validates and
# packs immediately and the author renames/extends a genuine class instead of pruning an example.

_INIT_EMPTY_MANIFEST = """\
[package]
name = "{name}"
version = "0.1.0"
author = "{author}"
interface = "interface.md"

[license]
spdx = "LicenseRef-skillpack-proprietary"
acceptance_required = true
terms = \"\"\"
Replace this with your real license terms. The substance of this package is licensed for use
by an AI agent on behalf of a license holder; it may not be redistributed verbatim.
\"\"\"

# Package-wide defaults overlaid under each [class.<name>]; each class overrides only what differs.
[class.defaults]
tier = "signed"
custody = "none"
representations = ["verbatim", "derived"]
license_acceptance_required = true
log_access = true

# Your first real class. Rename '{class_name}' to whatever this unit of substance is, then add
# one [class.<name>] table (and a matching substance/<name>.md) per additional unit. This is a
# starter class, not a placeholder to delete — `skillpack validate` and `pack` work as-is.
[class.{class_name}]
"""

_INIT_EMPTY_INTERFACE = """\
# {name} — interface

This is the always-open face of the package. It stays cleartext in every protection tier so
discovery, audit, and routing keep working even when the substance is sealed.

## What this pack does

Describe, in plain language, what each class of substance is for so an agent can decide whether
it is relevant — without reading the protected substance itself. Add one bullet per class.

- **`{class_name}`** — replace this with a one-line description of this class.
"""

_INIT_EMPTY_SUBSTANCE = """\
# Guide: {class_name}

Author the real substance of this class here. This is the protected content a licensed loader
opens; you author it by hand. Add a sibling substance/<name>.md for each additional class.
"""


_CLASS_NAME_RE = re.compile(r"[^a-z0-9_]+")


def _starter_class_name(pkg_name: str) -> str:
    """Derive a valid starter class identifier from the package name.

    Lowercases, replaces any run of non ``[a-z0-9_]`` with ``_``, trims leading/trailing ``_``,
    and falls back to ``guide`` if nothing usable survives (so ``--empty`` always yields a class
    whose name is a legal, file-safe identifier the author can rename).
    """
    slug = _CLASS_NAME_RE.sub("_", pkg_name.lower()).strip("_")
    return slug or "guide"


def cmd_init(args) -> int:
    dest = Path(args.dir)
    if dest.exists() and any(dest.iterdir()):
        raise CLIError(f"refusing to scaffold into non-empty directory {args.dir!r}")
    name = args.name or dest.name or "my-skillpack"
    author = args.author or "Your Name (replace me)"

    (dest / "substance").mkdir(parents=True, exist_ok=True)

    if args.empty:
        class_name = _starter_class_name(name)
        (dest / "manifest.toml").write_text(
            _INIT_EMPTY_MANIFEST.format(name=name, author=author, class_name=class_name),
            encoding="utf-8",
        )
        (dest / "interface.md").write_text(
            _INIT_EMPTY_INTERFACE.format(name=name, class_name=class_name), encoding="utf-8"
        )
        (dest / "substance" / f"{class_name}.md").write_text(
            _INIT_EMPTY_SUBSTANCE.format(class_name=class_name), encoding="utf-8"
        )
        print(f"scaffolded an example-free package -> {args.dir}")
        print(f"  manifest.toml, interface.md, substance/{class_name}.md")
        print(f"  (one starter class '{class_name}', no placeholder to delete)")
    else:
        (dest / "manifest.toml").write_text(
            _INIT_MANIFEST.format(name=name, author=author), encoding="utf-8"
        )
        (dest / "interface.md").write_text(_INIT_INTERFACE.format(name=name), encoding="utf-8")
        (dest / "substance" / "example_guide.md").write_text(_INIT_SUBSTANCE, encoding="utf-8")
        print(f"scaffolded a minimal package -> {args.dir}")
        print("  manifest.toml, interface.md, substance/example_guide.md")

    print(f"next: edit the files, then `skillpack validate {args.dir}` and `skillpack pack {args.dir} ...`")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skillpack", description="Compiled skill package reference tool.")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("keygen", help="generate an Ed25519 signing key")
    g.add_argument("--out", required=True)
    g.add_argument("--force", action="store_true", help="overwrite an existing key file (destroys the old key)")
    g.set_defaults(func=cmd_keygen)

    pub = sub.add_parser(
        "pubkey",
        help="print the full 64-char hex public key from a signing key file (the --expect-key value)",
    )
    pub.add_argument("keyfile", help="path to a signing (private) key file produced by keygen")
    pub.set_defaults(func=cmd_pubkey)

    it = sub.add_parser("init", help="scaffold a minimal, valid package source tree")
    it.add_argument("dir", help="destination directory (must be empty or not exist)")
    it.add_argument("--name", help="package name (default: the directory name)")
    it.add_argument("--author", help="author string for the manifest")
    it.add_argument(
        "--empty",
        "--no-example",
        dest="empty",
        action="store_true",
        help="scaffold a valid pack without the placeholder example class (seeds one starter "
        "class named after the pack instead), so a multi-class author has nothing to delete",
    )
    it.set_defaults(func=cmd_init)

    va = sub.add_parser("validate", help="collect every authoring problem in a source tree (no packing)")
    va.add_argument("src", help="package source directory to validate")
    va.add_argument(
        "--strict",
        action="store_true",
        help="also warn on class/interface drift (a [class.*] not represented in interface.md); "
        "advisory only, never fails validation",
    )
    va.set_defaults(func=cmd_validate)

    pk = sub.add_parser("pack", help="compile a source dir into a signed .skillpack")
    pk.add_argument("src")
    pk.add_argument("--key", required=True)
    pk.add_argument(
        "--created",
        required=True,
        help="ISO date (e.g. 2026-06-13) or 'today' for today's UTC date; required, no default",
    )
    pk.add_argument("--out", required=True)
    pk.add_argument("--custodial-out", help="write withheld custodial keys here")
    pk.set_defaults(func=cmd_pack)

    ins = sub.add_parser("inspect", help="show the always-open surface (verifies signature)")
    ins.add_argument("pack")
    ins.add_argument("--expect-key", help="pin provenance: require the signer's public key (hex) to match")
    ins.set_defaults(func=cmd_inspect)

    df = sub.add_parser(
        "diff",
        help="compare two packs at the policy layer (version, classes, per-class policy + "
        "substance-changed flag) without revealing any sealed content",
    )
    df.add_argument("pack_a", help="baseline pack")
    df.add_argument("pack_b", help="pack to compare against the baseline")
    df.add_argument("--json", action="store_true", help="emit the structured diff as JSON")
    df.set_defaults(func=cmd_diff)

    op = sub.add_parser("open", help="open one class's verbatim substance (gated)")
    op.add_argument("pack")
    op.add_argument("cls")
    op.add_argument("--accept-license", action="store_true")
    op.add_argument("--custodial-keys")
    op.add_argument("--expect-key", help="pin provenance: require the signer's public key (hex) to match")
    op.add_argument("--log", help="append a timestamped, artifact-bound access record (JSONL) here")
    op.set_defaults(func=cmd_open)

    rn = sub.add_parser(
        "run",
        help="execute a sealed 'executable' class and print ONLY its JSON result (source never "
        "leaves the runtime)",
    )
    rn.add_argument("pack")
    rn.add_argument("cls", help="name of an executable class (one whose representations include 'executable')")
    rn.add_argument("--input", help="inline JSON object passed to run(input) (default: {})")
    rn.add_argument(
        "--input-file",
        help="read the JSON object payload from this file ('-' for stdin)",
    )
    rn.add_argument("--accept-license", action="store_true")
    rn.add_argument("--custodial-keys")
    rn.add_argument("--expect-key", help="pin provenance: require the signer's public key (hex) to match")
    rn.add_argument("--log", help="append a timestamped, artifact-bound access record (JSONL) here")
    rn.set_defaults(func=cmd_run)

    ev = sub.add_parser("emit-vet-guides", help="render mapped classes into vet's guides.toml")
    ev.add_argument("pack")
    ev.add_argument("--accept-license", action="store_true")
    ev.add_argument("--mode", default="replace", choices=["replace", "prefix", "suffix"])
    ev.add_argument("--custodial-keys")
    ev.add_argument("--expect-key", help="pin provenance: require the signer's public key (hex) to match")
    ev.add_argument("--log", help="append a timestamped, artifact-bound access record (JSONL) here")
    ev.add_argument("--out", help="write the rendered guides.toml here instead of stdout (keeps stdout clean)")
    ev.set_defaults(func=cmd_emit_vet_guides)

    sb = sub.add_parser(
        "emit-skill-bundle",
        help="render the pack into a single plain-Markdown SKILL.md skill bundle",
    )
    sb.add_argument("pack")
    sb.add_argument("--accept-license", action="store_true")
    sb.add_argument("--custodial-keys")
    sb.add_argument("--expect-key", help="pin provenance: require the signer's public key (hex) to match")
    sb.add_argument("--log", help="append a timestamped, artifact-bound access record (JSONL) here")
    sb.add_argument("--out", help="write the rendered SKILL.md here instead of stdout (keeps stdout clean)")
    sb.set_defaults(func=cmd_emit_skill_bundle)

    return p


def main(argv: list[str] | None = None) -> int:
    """Run the CLI, funnelling every *user-triggerable* failure into a clean ``error:`` line.

    A raw traceback escaping this function indicates an internal bug, not bad input — so we
    catch the specific families a *user* can trigger and convert them to a one-line message with
    a non-zero exit, while leaving genuinely unexpected exceptions to surface for debugging:

    * ``SkillpackError`` — library policy/integrity/malformed-input errors and CLI validation.
    * ``OSError`` — missing/unreadable files and directories (a missing artifact, an empty pack
      dir whose ``manifest.toml`` is absent, a permission error writing a key).
    * ``InvalidTag`` — a sealed class opened under the wrong key (e.g. a tampered bundled key).
    * ``ValueError`` — a non-hex signing key, malformed JSON/TOML (both subclass ``ValueError``),
      and similar parse failures on user-supplied content.
    * ``KeyError`` — a manifest or artifact missing a structurally required field.
    """
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except SkillpackError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except (OSError, InvalidTag, ValueError, KeyError) as e:
        # Normalise to a clean message. KeyError stringifies with quotes already; keep it terse.
        detail = e.args[0] if (isinstance(e, KeyError) and e.args) else e
        print(f"error: {detail}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
