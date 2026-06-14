"""Command-line interface for skillpack.

    skillpack keygen            --out author.key
    skillpack pack    SRC_DIR   --key author.key --created 2026-06-13 \
                                --out pack.skillpack [--custodial-out keys.json]
    skillpack inspect pack.skillpack
    skillpack open    pack.skillpack CLASS [--accept-license] [--custodial-keys keys.json]
    skillpack emit-vet-guides pack.skillpack [--accept-license] [--mode replace] \
                                [--custodial-keys keys.json]

``inspect`` shows only the always-open surface (manifest, interface, derived) after verifying
the signature. ``open`` and ``emit-vet-guides`` cross the gate and need ``--accept-license``
(and, for custodial classes, the key file produced at pack time).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import crypto
from .adapters import vet as vet_adapter
from .load import SkillpackError, load
from .pack import pack, write_artifact


def _no_duplicate_keys(pairs):
    seen: dict = {}
    for key, value in pairs:
        if key in seen:
            raise SkillpackError(f"duplicate JSON key {key!r} in artifact — refusing to verify ambiguous input")
        seen[key] = value
    return seen


def _read_artifact(path: str) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as e:
        raise SkillpackError(f"invalid JSON in {path}: {e}") from e


def _make_key_provider(keys_path: str | None):
    if not keys_path:
        return None
    keys: dict[str, str] = json.loads(Path(keys_path).read_text(encoding="utf-8"))
    # The provider receives a context dict (see load.KeyProvider); release by key_id.
    return lambda ctx: bytes.fromhex(keys[ctx["key_id"]]) if ctx.get("key_id") in keys else None


def _write_secret(path: str, contents: str) -> None:
    """Write key material with owner-only permissions (demo-grade; use a KMS for real keys)."""
    p = Path(path)
    p.write_text(contents, encoding="utf-8")
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def cmd_keygen(args) -> int:
    sk = crypto.generate_signing_key()
    _write_secret(args.out, crypto.private_key_hex(sk) + "\n")
    print(f"wrote private signing key -> {args.out} (mode 0600)")
    print(f"public key: {crypto.public_key_hex(sk)}")
    print(f"fingerprint: {crypto.fingerprint(crypto.public_key_hex(sk))}  (pin this with --expect-key)")
    return 0


def cmd_pack(args) -> int:
    sk = crypto.signing_key_from_hex(Path(args.key).read_text(encoding="utf-8"))
    result = pack(args.src, sk, created=args.created)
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
    loaded = load(_read_artifact(args.pack), expect_public_key=args.expect_key)
    m = loaded.artifact["manifest"]
    print(f"# {m['name']}  v{m['version']}  by {m['author']}  ({m['created']})")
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


def _persist_log(loaded, log_path) -> None:
    if not log_path:
        return
    n = loaded.write_access_log(log_path)
    print(f"# wrote {n} access-log entr{'y' if n == 1 else 'ies'} -> {log_path}", file=sys.stderr)


def cmd_open(args) -> int:
    loaded = load(
        _read_artifact(args.pack),
        accept_license=args.accept_license,
        key_provider=_make_key_provider(args.custodial_keys),
        expect_public_key=args.expect_key,
    )
    print(loaded.verbatim(args.cls))
    _persist_log(loaded, args.log)
    return 0


def cmd_emit_vet_guides(args) -> int:
    loaded = load(
        _read_artifact(args.pack),
        accept_license=args.accept_license,
        key_provider=_make_key_provider(args.custodial_keys),
        expect_public_key=args.expect_key,
    )
    print(vet_adapter.to_guides_toml(loaded, mode=args.mode))
    _persist_log(loaded, args.log)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="skillpack", description="Compiled skill package reference tool.")
    sub = p.add_subparsers(dest="command", required=True)

    g = sub.add_parser("keygen", help="generate an Ed25519 signing key")
    g.add_argument("--out", required=True)
    g.set_defaults(func=cmd_keygen)

    pk = sub.add_parser("pack", help="compile a source dir into a signed .skillpack")
    pk.add_argument("src")
    pk.add_argument("--key", required=True)
    pk.add_argument("--created", required=True, help="ISO date, e.g. 2026-06-13")
    pk.add_argument("--out", required=True)
    pk.add_argument("--custodial-out", help="write withheld custodial keys here")
    pk.set_defaults(func=cmd_pack)

    ins = sub.add_parser("inspect", help="show the always-open surface (verifies signature)")
    ins.add_argument("pack")
    ins.add_argument("--expect-key", help="pin provenance: require the signer's public key (hex) to match")
    ins.set_defaults(func=cmd_inspect)

    op = sub.add_parser("open", help="open one class's verbatim substance (gated)")
    op.add_argument("pack")
    op.add_argument("cls")
    op.add_argument("--accept-license", action="store_true")
    op.add_argument("--custodial-keys")
    op.add_argument("--expect-key", help="pin provenance: require the signer's public key (hex) to match")
    op.add_argument("--log", help="append a timestamped, artifact-bound access record (JSONL) here")
    op.set_defaults(func=cmd_open)

    ev = sub.add_parser("emit-vet-guides", help="render mapped classes into vet's guides.toml")
    ev.add_argument("pack")
    ev.add_argument("--accept-license", action="store_true")
    ev.add_argument("--mode", default="replace", choices=["replace", "prefix", "suffix"])
    ev.add_argument("--custodial-keys")
    ev.add_argument("--expect-key", help="pin provenance: require the signer's public key (hex) to match")
    ev.add_argument("--log", help="append a timestamped, artifact-bound access record (JSONL) here")
    ev.set_defaults(func=cmd_emit_vet_guides)

    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except SkillpackError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
