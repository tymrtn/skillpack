"""Render a loaded skill package into a plain-Markdown ``SKILL.md`` *skill bundle*.

This is the second consumer adapter, and its whole reason to exist is **adoption without a
dependency**: ``vet`` is one possible consumer, but a pack should also drop into the broadest
possible target — a single Markdown file an agent can read directly. No tool needs to learn the
``.skillpack`` format; it renders down to a ``SKILL.md`` with YAML frontmatter (the convention
many agent runtimes already read) plus a body of plain prose. If you can read Markdown, you can
consume a pack.

What it renders, and why each part is here:

* **Frontmatter** carries the always-open identity — name, license SPDX, the signer fingerprint,
  and whether provenance was *pinned* (verified against a key trusted out of band) or merely
  self-signed (integrity only). A consumer that trusts the bundle should see, in the file
  itself, exactly how much the signature proves.
* **The interface** is copied verbatim from the pack's always-open face. It needs no gate.
* **Per class**, the body emits the *derived* routing view — the looser-policy representation,
  so it is always safe to include. For an open class that is a summary + de-salienced, capped
  keyword index. For a **custodial** (withheld) class the artifact's derived view carries no raw
  keywords, only a coarse set of hash-bucketed category tokens, so the bundle emits that
  membership signal and states plainly that the raw keywords were withheld — a withheld class is
  never reconstructable from this open surface. For a class whose verbatim substance the loader
  actually opened, the full guide text is inlined under it; opening is license- and key-gated by
  the loader, exactly as for vet. An **executable-only** class (no ``verbatim`` in its declared
  representations) is never inlined at all — the bundle emits an invocation note pointing at
  ``skillpack run``, because that class's substance is exercised, not read.

Like every adapter, this is a "lock, not a vault": once a verbatim class is rendered into the
bundle it is cleartext that an agent will read. The pack's protection did its work at the
boundary (provenance, license acceptance, per-open attribution); the bundle inherits no further
confidentiality. A class the caller did not authorise simply is not inlined — its derived view
still routes, and the bundle states plainly that the verbatim guide was withheld.
"""

from __future__ import annotations

from ..load import (
    KeyUnavailable,
    LicenseNotAccepted,
    LoadedPack,
    PolicyViolation,
)

#: Errors the loader raises when a class cannot be opened for a *policy* reason (license not
#: accepted, custodial key absent/denied, or a transplanted seal). These are not bugs: they mean
#: "the caller is not authorised to inline this verbatim guide", so the bundle records that the
#: guide was withheld rather than crashing the whole render.
_WITHHELD = (LicenseNotAccepted, KeyUnavailable, PolicyViolation)


def _yaml_scalar(value: str) -> str:
    """Quote a frontmatter scalar so a colon, ``#``, or leading sigil can't break the YAML.

    Single-quoted YAML treats every character literally except the single quote, which is
    escaped by doubling — so this is safe for license SPDX strings, signer hex, and names.
    """
    return "'" + value.replace("'", "''") + "'"


def _frontmatter(pack: LoadedPack) -> str:
    if pack.provenance_pinned:
        provenance = "pinned"  # signer matched a key trusted out of band
    else:
        provenance = "self-signed"  # integrity only — proves unmodified, NOT who authored it
    lines = [
        "---",
        f"name: {_yaml_scalar(pack.name)}",
        f"license: {_yaml_scalar(pack.artifact['manifest']['license']['spdx'])}",
        f"signer_fingerprint: {_yaml_scalar(pack.signer_fingerprint)}",
        f"provenance: {provenance}",
        f"license_accepted: {'true' if pack.accepted_license else 'false'}",
        "generator: skillpack/skill_bundle",
        "---",
    ]
    return "\n".join(lines)


def _derived_block(pack: LoadedPack, class_name: str) -> list[str]:
    """The always-safe routing view for a class.

    For an open class this is the summary plus the de-salienced, capped keyword index. For a
    *withheld* (custodial) class the artifact's derived view carries no raw keywords — only a
    coarse, lossy set of hash-bucketed category tokens — so the bundle emits that membership
    signal and states plainly that the raw routing keywords were withheld. The bundle must never
    reconstruct a withheld class's substance from any open surface, so it renders only what the
    (already-lossy) artifact exposes; it does not re-derive keywords from the verbatim text.
    """
    if class_name not in pack.artifact["derived"]:
        return ["_No derived routing view for this class._"]
    d = pack.derived(class_name)
    if d.get("policy") == "withheld":
        buckets = ", ".join(f"`{b}`" for b in d.get("category_buckets", []))
        return [
            f"- **routing summary:** {d.get('summary', '')}",
            f"- **routing categories (lossy):** {buckets}" if buckets else "- **routing categories (lossy):** _none_",
            "- **routing keywords:** _withheld — this class is custodial; only coarse category "
            "buckets are exposed on the open surface._",
        ]
    keywords = ", ".join(f"`{k}`" for k in d.get("keywords", []))
    return [
        f"- **routing summary:** {d.get('summary', '')}",
        f"- **routing keywords:** {keywords}" if keywords else "- **routing keywords:** _none_",
    ]


def to_skill_bundle(pack: LoadedPack) -> str:
    """Render *pack* into a single ``SKILL.md`` document and return it as a string.

    Every class contributes its open derived routing view. A class whose verbatim substance the
    loader can open (license accepted, and a custodial key present where required) additionally
    gets its full guide text inlined; one the caller is not authorised to open is marked as
    withheld but still routes via its derived view — the bundle never silently drops a class.
    """
    parts: list[str] = [_frontmatter(pack), ""]

    parts.append(f"# {pack.name}")
    parts.append("")
    parts.append(
        "> Compiled from a `.skillpack` artifact. The interface and per-class routing views below "
        "are always open; a verbatim guide appears only for a class the loader was authorised to "
        "open (license acceptance, plus a custodial key where the class requires one)."
    )
    parts.append("")

    parts.append("## Interface")
    parts.append("")
    parts.append(pack.interface().rstrip())
    parts.append("")

    parts.append("## License")
    parts.append("")
    parts.append(pack.license_terms.strip())
    parts.append("")

    parts.append("## Classes")
    parts.append("")
    for class_name in pack.class_names():
        parts.append(f"### {class_name}")
        parts.append("")
        parts.extend(_derived_block(pack, class_name))
        parts.append("")
        reps = pack.representations(class_name)
        if "verbatim" not in reps:
            # Not servable as text on ANY surface — the load layer enforces this too, but the
            # bundle states it affirmatively rather than as a policy failure. An executable
            # class is *invoked*, and only its JSON result is ever visible.
            if "executable" in reps:
                parts.append(
                    f"**Executable (result-only):** this class has no readable representation. "
                    f"Invoke it with `skillpack run <pack> {class_name} --input '{{...}}'` — the "
                    f"sealed substance runs in an isolated subprocess and only the JSON result "
                    f"is returned."
                )
            else:
                parts.append("_This class declares no verbatim representation; nothing to inline._")
            parts.append("")
            continue
        try:
            guide = pack.verbatim(class_name)  # license/key-gated open
        except _WITHHELD as e:
            parts.append(
                f"_Verbatim guide withheld — not authorised to open this class "
                f"({type(e).__name__}). The routing view above still lets an agent decide "
                f"relevance._"
            )
            parts.append("")
            continue
        parts.append("**Guide (verbatim):**")
        parts.append("")
        parts.append(guide.strip())
        parts.append("")

    return "\n".join(parts).rstrip() + "\n"
