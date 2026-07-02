# Writing your own adapter

An adapter is a small, one-directional function: `LoadedPack -> str` (or bytes) that renders a
pack into whatever target *you* consume. You do not have to adopt `vet` or the `SKILL.md` bundle —
write the ~20 lines that target your tool. The two adapters in `src/skillpack/adapters/` are
worked examples; this is the recipe.

A `LoadedPack` (see `src/skillpack/load.py`) gives you exactly what you need:

1. **List the classes.** `pack.class_names()` returns every unit of substance. `pack.name`,
   `pack.license_terms`, `pack.signer_fingerprint`, and `pack.provenance_pinned` are the
   always-open identity — surface them so a consumer can see what the signature proves.
2. **Always include the interface and derived view.** `pack.interface()` and
   `pack.derived(class_name)` (summary + de-salienced keyword index) are open under a looser
   policy — no license, no key. Use them for routing even when a class stays sealed. For a
   **custodial** class the derived view is deliberately reduced to a coarse, lossy *membership*
   signal: `policy == "withheld"`, `keywords == []`, and a small `category_buckets` list of
   hash-bucketed tokens. Render those buckets if you like, but **never re-derive keywords from
   the verbatim text for a withheld class** — that would reconstruct on an open surface exactly
   the substance the custodial seal gates. Surface only what the (already-lossy) artifact exposes.
3. **Open verbatim only when you mean to.** `pack.verbatim(class_name)` is the gate. It enforces
   the signed manifest's tier and may raise `LicenseNotAccepted`, `KeyUnavailable`, or
   `PolicyViolation`. Decide per class: inline the guide if authorised, else record that it was
   withheld — don't crash the whole render.
4. **Respect license acceptance.** Pass `accept_license=True` to `load`/`loads` only after the
   caller has actually seen `pack.license_terms`. A class can require acceptance even when the
   package-level license does not; the loader treats the global flag as a floor.

## Authoring convention: custodial interface entries state the *category*, never the mechanism

The interface (`interface.md`) is **always open in every tier** — it is a separate channel from
the sealed substance. So a custodial class whose interface entry spells out *how* the guide works
re-exposes, on an open surface, the very method the custodial seal was meant to gate. The
convention: **a custodial class's interface précis states what category it covers, never the
mechanism.** Write "credentials and key handling," not "compute the witness hash by concatenating
the salt and deriving the seal key." `skillpack validate` emits a non-blocking `warning:` when a
custodial class's précis looks long or mechanism-bearing (imperative verbs like *compute, hash,
derive, encrypt, sign, flag*) so you can tighten it to a category label. The bundled example in
`examples/secure-review-pack/` follows this convention.

That is the whole contract. Keep the adapter arm's-length: import no third-party tool's code and
redistribute none of its content — render only the pack's own author-authored substance into the
target's documented shape, exactly as `adapters/vet.py` and `adapters/skill_bundle.py` do.
Opened verbatim text is cleartext in the output ("a lock, not a vault"): the pack's protection
lives at the boundary — provenance, license acceptance, per-open attribution — not in the
rendered file. Wire a CLI subcommand the way `cmd_emit_skill_bundle` does, and add a test that
parses your output and asserts its structure.
