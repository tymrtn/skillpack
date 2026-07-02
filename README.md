# skillpack

[![tests](https://github.com/tymrtn/skillpack/actions/workflows/test.yml/badge.svg)](https://github.com/tymrtn/skillpack/actions/workflows/test.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**A reference implementation of the *compiled skill package* — a third distribution model for
AI-agent skills.** An owned artifact: signed, carrying its own license terms, and *selectively
opaque* (readable interface, protected substance). This repo demonstrates the format end to
end and shows it interoperating with [Imbue `vet`](https://github.com/imbue-ai/vet) through
`vet`'s own documented extension point.

> This is a demonstration of a **format**, not a product — and not a fork of `vet`. It bundles
> no `vet` code and redistributes none of `vet`'s content. See [AGPL & clean-room](#agpl--clean-room).

## The gap

A coding-agent "skill" whose value is judgment — review heuristics, decision procedures,
worked examples — has exactly two ways to reach a user today:

1. **Naked source.** Ship the method as plain text (a `SKILL.md`, a `guides.toml`). Publish
   it and you lose control of it — it can be copied, forked, or silently lifted.
2. **Hosted API.** Hide the method behind an endpoint. Now the user rents, owns nothing, and
   depends on your uptime.

Software has had a **third** model for decades — the *owned artifact*: a thing you buy,
install, sign, license, and carry between machines. Agent-consumable knowledge never got one.
`skillpack` is a concrete proposal for that third option.

## Why `vet` is the worked example

`vet` is the cleanest specimen of the gap, and the most honest one to build against: it is a
genuinely open, well-loved tool whose entire value is *prompt-engineered judgment* — a
calibrated corpus of code-review guides plus a precision filter. Today that judgment ships as
readable Python anyone can copy. `vet` also already cut the **interface/substance seam** we
need: its issue-code names and `guides.toml` override schema are the public interface; the
guide bodies are the substance. We render a compiled pack straight into that seam.

**`vet` itself should stay open** — its community guides, trust, and no-data-collection stance
are the point. This repo uses `vet` as an anatomy lesson and an interop target, not as an
argument to close anything. The compiled format is for a *different* author: the security
vendor, regulated-industry team, or domain expert whose review method is the saleable product
and who therefore cannot ship it as naked source.

## Install

```bash
pip install -e ".[dev]"   # or: pip install -e .
```

## Quickstart

```bash
# 1. Author makes a signing key (provenance) and compiles the example pack.
skillpack keygen --out author.key
skillpack pack examples/secure-review-pack --key author.key --created 2026-06-13 \
    --out secure-review.skillpack --custodial-out custodial-keys.json

# 2. Anyone can inspect the OPEN surface — no license, no keys. Discovery and audit still work.
skillpack inspect secure-review.skillpack

# 3. A license holder opens protected substance. The bundled-key class opens on its own; the
#    custodial class needs the key the author released.
skillpack open secure-review.skillpack insecure_code --accept-license
skillpack open secure-review.skillpack hardcoded_secret --accept-license \
    --custodial-keys custodial-keys.json

# 4. Render the pack into vet's guides.toml and let vet consume it.
mkdir -p .vet
skillpack emit-vet-guides secure-review.skillpack --accept-license \
    --custodial-keys custodial-keys.json > .vet/guides.toml

# 5. ...or render the SAME pack into a plain-Markdown SKILL.md bundle — no vet, no tool to adopt.
skillpack emit-skill-bundle secure-review.skillpack --accept-license \
    --custodial-keys custodial-keys.json > SKILL.md

# 6. Result-only execution: an *executable* class is decrypted into an isolated subprocess and
#    only its JSON result comes back. The sealed source — here, a severity-scoring table —
#    never appears in the agent's prompt, output, or logs.
skillpack run secure-review.skillpack severity_score --accept-license \
    --custodial-keys custodial-keys.json \
    --input '{"category": "sql_injection", "contexts": ["internet_facing"]}'
# {"known": true, "severity": 10.0, "gate": "block"}
```

Two consumers ship with the format, so adopting a pack never requires adopting a particular
tool: [`adapters/vet.md`](adapters/vet.md) renders into `vet`'s `guides.toml`, and
[`adapters/skill_bundle.md`](adapters/skill_bundle.md) renders into a single plain-Markdown
`SKILL.md` any agent runtime can read. To target your own tool, follow the ~20-line recipe in
[`docs/writing-adapters.md`](docs/writing-adapters.md).

## The three design properties, in code

- **Threat-tunable gate** — protection is a *declared parameter*, not a uniform promise. Each
  class picks a tier: `signed` (cleartext, integrity-protected), `bundled-key` (sealed, key
  rides along — honest obfuscation), or `custodial` (sealed, key withheld). See
  [`policy.py`](src/skillpack/policy.py).
- **Key-custody spectrum** — `none → bundled → platform → author`. Enforcement strength is
  *bounded by* key-custody strength — necessary, not sufficient (runtime integrity, attestation,
  and output controls matter too). The `bundled-key` tier is labeled obfuscation in the source,
  not security. See [`load.py`](src/skillpack/load.py).
- **Representation by class** — a package carries the same unit as both a gated **verbatim**
  representation and an open, lossy **derived** representation, so an agent can *route over* a
  guide it isn't licensed to reproduce. The derived view is a **de-salienced, alphabetised,
  capped term set** (no counts, no ranking, coarse size band): it answers "does this guide
  mention SSRF / deserialization?" without reconstructing the guide's emphasis. It is capped by
  an **absolute coverage fraction** of the guide's distinct vocabulary, so even a short, flat
  guide (where no term repeats) cannot retain ~100% of its content words. A **custodial** class
  goes further: its open derived view is reduced to a coarse, lossy **membership** signal — a
  ≤8 set of hash-bucketed category tokens, with the raw routing keywords suppressed entirely —
  so the withheld substance is not reconstructable from any open surface (bundle included). The
  earlier salience-ranked, count-bearing index is available only as an explicit per-class opt-in
  (`derived_verbatim = true`), because a ranked keyword list of a short, dense guide is itself
  a recognisable fingerprint of the protected text — and that opt-in is **forbidden on the
  custodial tier** (manifest/`validate` rejects it). See `_derived_representation` in
  [`pack.py`](src/skillpack/pack.py).

These three knobs are set by the author, by hand, per unit, and are kept **independent** —
`tests/test_decoupling.py` enforces that the access policy and the representation choice never
determine key-release.

## Result-only execution: `skillpack run`

Every path above ends the same way: licensed cleartext in a model prompt, protected only at
the boundary. `skillpack run` is the one path that doesn't. A class declared
`representations = ["executable"]` carries executable substance (a `run(input: dict) -> dict`
function — a scoring table, a validator's rule set, a private constant used but never
returned). At invocation it is decrypted through the same gated load path as `open` —
signature, license acceptance, key custody all still enforced — written to an owner-only
tempdir, executed in a hermetic subprocess with an empty stdin, and removed; the caller
receives **only** the JSON result. A failure surfaces only the exception's type name, never
its message or traceback, because sealed code raising an error would otherwise quote itself
onto a consumer-visible surface.

What this buys: the substance is *used but never seen*. On a closed text API — where
soft-prompts, adapters, and embedding-conditioning are unavailable — this is the only tier
whose protected content never enters the model's context at all. The load-bearing test is
[`tests/test_run.py`](tests/test_run.py): a sentinel string embedded in sealed source must be
absent from the run result, the CLI stdout, and the error path.

What it does not buy: the machine owner can still capture the plaintext at execution time —
the subprocess and tempfile are on their hardware, under their uid. Key custody bounds apply
exactly as before; on the `bundled-key` tier this is obfuscation like everything else. The
right unit to seal this way is one whose **output is much smaller than its substance** (a
10-line score from a 200-line rule table); a unit that emits its own substance as output gains
nothing from the seal.

## A lock, not a vault

The honest limits, conceded up front (they are the whole credibility of the idea):

- **It cannot prevent capture at first authorized use — for content served as text.** A
  licensed consumer that opens a guide has the cleartext. `emit-vet-guides` writes that
  cleartext into `guides.toml`, because that is the only thing `vet` can consume — and from
  there it enters a model prompt in the clear. The protection does its work *at the boundary*
  — tamper-evidence, optional provenance pinning (`--expect-key`), and license acceptance —
  not after. (Executable classes served via `run` are the exception *at the agent boundary*:
  used, not seen — though still capturable by the machine owner, per above.)
- **Enforcement strength is bounded by key custody.** The `bundled-key` tier is obfuscation; a
  determined reader with the file recovers the key. Only `custodial` custody makes the seal more
  than a speed bump — and even then, runtime integrity and output controls bound it further.
- **For content that must enter the model context, the derived representation buys nothing.**
  Representation-by-class helps only where routing can happen on a lossy view; if the verbatim
  text has to reach the model to be useful, you are back to relying on the seal and the
  license. The derived view is now de-salienced (no ranking or counts) so it does not itself
  leak a fingerprint of the protected text, but it is a *routing* aid, not a second copy.

A lock is routinely defeated and is ubiquitous anyway — because it deters the opportunistic and
makes the boundary unambiguous. (The reference loader's access record is in-process and
demo-grade; a durable, signed audit trail is future work — see [Known limitations](#known-limitations).)
That is the design claim here. Nothing stronger.

## Verifying provenance

A bare signature proves a package is **unmodified**, not **who wrote it** — the signer's key
travels inside the artifact. To verify authorship, pin the author's key (obtained out of band)
with `--expect-key`:

```bash
skillpack inspect pack.skillpack --expect-key <author-public-key-hex>
```

Without `--expect-key` the loader reports `integrity OK (self-signed)`; with a matching key it
reports `provenance VERIFIED`. The same flag works on `open` and `emit-vet-guides`.

## AGPL & clean-room

`vet` is licensed AGPL-3.0. This project is deliberately arm's-length from it:

- **No `vet` code** is imported, vendored, linked, or modified.
- **No `vet` content** is redistributed. The adapter emits the `guides.toml` *schema* that
  `vet` documents publicly, and references `vet`'s public issue-code *names*. Addressing a
  documented data interface is interoperation, not a derivative work.
- **All example content** in `examples/secure-review-pack/` is original, authored here.

`skillpack`'s own code is Apache-2.0 (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

## Known limitations

This is a v0.1 reference implementation of a *format*, and it is deliberate about what it does
**not** yet do:

- **Provenance is opt-in, not assumed.** A signature alone is self-certifying; authorship is
  only established when a verifier pins the key (`--expect-key`). There is no key directory,
  web of trust, or transparency log here.
- **Attribution is durable, not non-repudiable.** Each open is timestamped and bound to the
  artifact digest, and `--log` (or `write_access_log()`) persists an append-only JSONL record of
  what was opened, when, and from which signed package. What it still lacks is a binding to the
  *opener's* verified identity (and per-license watermarking, described in the paper) — those
  need an external identity system.
- **Key handling is demo-grade.** Signing and custodial keys are written as plaintext hex/JSON
  (mode `0600`). Whoever holds a custodial key can decrypt — that is what custody *means* — so
  production use wants a KMS/HSM or an agent that never writes raw keys to disk.
- **Canonicalization is JSON sort-keys** (JCS-adjacent), not full JCS/RFC 8785. Floats are
  rejected inside `load()` (so a library consumer of `load(json.loads(text))` is defended, not
  only the CLI), and duplicate keys are rejected at parse time by `loads()`/the CLI, but a
  hardened format would adopt a standard canonical scheme.
- **`bundled-key` is obfuscation by construction** — the key ships with the artifact. It marks
  a boundary; it does not keep a determined holder out.
- **Representation-by-class only helps where routing can act on the lossy view.** When the
  verbatim text must reach the model to be useful, the derived view buys nothing. The default
  derived view is de-salienced (alphabetised, no counts, peak terms shaved, coarse size band)
  so it supports a membership/routing test without exposing the guide's emphasis; opting a
  class into the legacy salience-ranked index (`derived_verbatim`) re-introduces that leak by
  the author's explicit choice.

- **Seal binding is per-package.** A sealed unit's AEAD associated data binds the package name,
  class, tier, and (custodial) key_id, all drawn from the *signed manifest* at open time. A
  sealed custodial blob therefore cannot be transplanted into a different package and opened
  even if its key leaks — but this binds a unit to a *package identity*, not to an external
  transparency log; it is integrity for the seal, not a substitute for key custody.

## Tests

```bash
pytest
```

## The paper

This format is defined and motivated in the whitepaper *Compiled Skill Packages: a
distribution format for protected expert knowledge in agentic systems* (preprint, 2026).
**Preprint link:** _added on publication._

## Status

Reference implementation, v0.1 — built to make the format concrete and to test it against a
real consumer. Interfaces will change. Issues and design critique welcome.
