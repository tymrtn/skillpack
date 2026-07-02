"""Compare two compiled packages at the *policy* layer — without revealing any sealed content.

``diff(a, b)`` reports how package *b* differs from package *a* using only their always-open
surface: the signed manifest. It answers the questions a reviewer asks before accepting a new
build of a pack they already hold:

* did the **version** change?
* were **classes added or removed**?
* for a class present in both, did its **policy** change — tier, custody, access flags,
  declared representations, the derived-index opt-in?
* did a class's **substance** change?

The last point is the careful one. A diff that printed the new substance would defeat the whole
format: the substance is exactly what the seal protects. So substance is compared *only* by the
one-way ``substance_digest`` the manifest already carries (a SHA-256 of the plaintext, recorded
at pack time). A digest match means "same substance"; a mismatch means "substance changed". The
diff reports that boolean and nothing else — never a byte of either version, never the digests'
preimages. This holds for sealed *and* cleartext classes alike: even a ``signed``-tier class,
whose bytes happen to be readable in the artifact, is reported by digest flag only, so the diff's
output is uniform and content-free regardless of tier.

The function is pure and takes already-verified artifacts (the caller loads each through
``loads``/``load``, so signatures and provenance are checked before any diffing). It reads only
``artifact["manifest"]`` — it does not touch ``artifact["substance"]`` at all.
"""

from __future__ import annotations

from typing import Any

#: Per-class manifest fields compared in cleartext. These are *policy*, not content: how a class
#: is represented/guarded and what a loader must satisfy. Showing them is the point of a diff.
#: ``substance_digest`` is deliberately NOT here — it is handled separately as a flag-only field.
_CLEARTEXT_CLASS_FIELDS = ("tier", "custody", "representations", "derived_verbatim")


def _classes_by_name(manifest: dict) -> dict[str, dict]:
    return {c["name"]: c for c in manifest.get("classes", [])}


def _access_of(cls: dict) -> dict:
    """The access-policy sub-table, with stable defaults so a missing flag compares cleanly."""
    access = cls.get("access", {}) or {}
    return {
        "license_acceptance_required": bool(access.get("license_acceptance_required", True)),
        "log_access": bool(access.get("log_access", True)),
    }


def _normalise_field(value: Any) -> Any:
    """Make a field value order-stable for comparison without changing its meaning.

    ``representations`` is a list whose *membership* is what matters to policy, not its order;
    comparing as a sorted list avoids reporting a no-op reorder as a change. Scalars pass through.
    """
    if isinstance(value, (list, tuple)):
        return sorted(value)
    return value


def _diff_one_class(a: dict, b: dict) -> dict:
    """Diff a single class present in both packs. Returns a record of what changed.

    Cleartext policy fields report their before/after values. Substance reports ONLY a boolean
    ``changed`` derived from the two ``substance_digest`` values — the digests' preimages (the
    actual substance) are never read, compared as text, or emitted.
    """
    field_changes: dict[str, dict] = {}
    for field in _CLEARTEXT_CLASS_FIELDS:
        av = _normalise_field(a.get(field))
        bv = _normalise_field(b.get(field))
        if av != bv:
            field_changes[field] = {"from": av, "to": bv}

    # Access flags compared as a small sub-record (cleartext policy, not content).
    a_access, b_access = _access_of(a), _access_of(b)
    access_changes = {
        k: {"from": a_access[k], "to": b_access[k]}
        for k in sorted(a_access)
        if a_access[k] != b_access[k]
    }
    if access_changes:
        field_changes["access"] = access_changes

    # Substance: digest-only comparison. We compare the opaque digest strings, never the bytes
    # behind them. A missing digest (e.g. a pack built before digests existed) is treated as
    # "unknown" and surfaced honestly rather than guessed.
    a_dig = a.get("substance_digest")
    b_dig = b.get("substance_digest")
    if a_dig is None or b_dig is None:
        substance = {"comparable": False, "changed": None}
    else:
        substance = {"comparable": True, "changed": a_dig != b_dig}

    return {"policy": field_changes, "substance": substance}


def diff(a: dict, b: dict) -> dict:
    """Structured, content-free diff of two verified artifacts (b relative to a).

    The returned dict is the single source of truth for both the JSON and the text renderer::

        {
          "version": {"from": ..., "to": ..., "changed": bool},
          "added_classes":   ["..."],   # in b, not in a
          "removed_classes": ["..."],   # in a, not in b
          "changed_classes": {
              "<name>": {
                  "policy": {<field>: {"from":..., "to":...}, "access": {...}},
                  "substance": {"comparable": bool, "changed": bool | None},
              },
              ...
          },
          "any_changes": bool,
        }

    Only ``artifact["manifest"]`` is read. No substance bytes are touched, for either pack.
    """
    ma, mb = a["manifest"], b["manifest"]

    va, vb = ma.get("version"), mb.get("version")
    version = {"from": va, "to": vb, "changed": va != vb}

    ca, cb = _classes_by_name(ma), _classes_by_name(mb)
    added = sorted(set(cb) - set(ca))
    removed = sorted(set(ca) - set(cb))

    changed: dict[str, dict] = {}
    for name in sorted(set(ca) & set(cb)):
        rec = _diff_one_class(ca[name], cb[name])
        substance_changed = rec["substance"]["changed"] is True
        if rec["policy"] or substance_changed:
            changed[name] = rec

    any_changes = bool(
        version["changed"] or added or removed or changed
    )

    return {
        "version": version,
        "added_classes": added,
        "removed_classes": removed,
        "changed_classes": changed,
        "any_changes": any_changes,
    }


# --- human-readable rendering ------------------------------------------------

def _fmt_version(v: Any) -> str:
    return str(v) if v else "(unversioned)"


def _fmt_value(v: Any) -> str:
    """Render a cleartext policy value compactly. Lists become comma-joined; None -> default."""
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(str(x) for x in v) + "]"
    return str(v)


def render_text(d: dict, *, name_a: str, name_b: str) -> str:
    """Render a :func:`diff` result as a readable report. Content-free by construction —
    it only formats the structured diff, which already carries no substance bytes.
    """
    lines: list[str] = []
    lines.append(f"diff: {name_a} -> {name_b}")

    ver = d["version"]
    if ver["changed"]:
        lines.append(f"  version: {_fmt_version(ver['from'])} -> {_fmt_version(ver['to'])}")
    else:
        lines.append(f"  version: {_fmt_version(ver['from'])} (unchanged)")

    if d["added_classes"]:
        lines.append("  added classes:")
        for n in d["added_classes"]:
            lines.append(f"    + {n}")
    if d["removed_classes"]:
        lines.append("  removed classes:")
        for n in d["removed_classes"]:
            lines.append(f"    - {n}")

    if d["changed_classes"]:
        lines.append("  changed classes:")
        for name, rec in d["changed_classes"].items():
            lines.append(f"    ~ {name}")
            for field, change in rec["policy"].items():
                if field == "access":
                    for flag, fc in change.items():
                        lines.append(
                            f"        access.{flag}: {_fmt_value(fc['from'])} -> {_fmt_value(fc['to'])}"
                        )
                else:
                    lines.append(
                        f"        {field}: {_fmt_value(change['from'])} -> {_fmt_value(change['to'])}"
                    )
            sub = rec["substance"]
            if not sub["comparable"]:
                lines.append("        substance: not comparable (a pack lacks a substance digest)")
            elif sub["changed"]:
                # Flag only. We never print the substance, nor the digests' preimages.
                lines.append("        substance: CHANGED (digest mismatch; content not shown)")
            # An unchanged-substance class only appears here if its *policy* changed; say so.
            elif rec["policy"]:
                lines.append("        substance: unchanged")

    if not d["any_changes"]:
        lines.append("  no differences")

    return "\n".join(lines) + "\n"
