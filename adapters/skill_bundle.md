# Consumer: a compiled skill package → a plain-Markdown `SKILL.md` bundle

This adapter renders a compiled skill package into a single **`SKILL.md`** file: YAML
frontmatter plus plain Markdown prose. It exists so adopting a pack costs nothing — you do **not**
have to adopt [`vet`](https://github.com/imbue-ai/vet), or any other tool, to consume one. If an
agent runtime can read a Markdown file with frontmatter (most can), it can read a pack.

## The target it renders into

A `SKILL.md` skill bundle is the broadest possible consumer surface: a self-contained document
an agent reads directly, with no knowledge of the `.skillpack` format. The renderer emits:

- **Frontmatter** — `name`, `license` (SPDX), `signer_fingerprint`, `provenance`
  (`pinned` vs `self-signed`), and `license_accepted`. This puts the trust facts *in the file*:
  a self-signed bundle proves it is unmodified, not who authored it; a pinned bundle was verified
  against a key trusted out of band.
- **The interface** — copied verbatim from the pack's always-open face. No gate.
- **A section per class** — the open *derived* routing view (summary + de-salienced keyword
  index) for every class, and, for each class the loader was authorised to open, the full
  verbatim guide inlined beneath it.

## Rendering a pack into that target

```bash
# 1. Compile the example pack (one-time, by the pack's author).
skillpack keygen --out author.key
skillpack pack examples/secure-review-pack --key author.key --created 2026-06-13 \
    --out secure-review.skillpack --custodial-out custodial-keys.json

# 2. Anyone can inspect the open surface without the license or keys.
skillpack inspect secure-review.skillpack

# 3. A license holder renders the pack into a single SKILL.md. The custodial class needs the
#    key the author released; the bundled-key class does not.
skillpack emit-skill-bundle secure-review.skillpack \
    --accept-license --custodial-keys custodial-keys.json > SKILL.md

# 4. Any agent runtime that reads SKILL.md-style bundles now consumes the pack as plain text.
```

A class the caller is **not** authorised to open (license not accepted, or a custodial key
absent) is not inlined — but its derived routing view still appears, and the section states the
verbatim guide was withheld. The bundle never silently drops a class.

## Why this is a second consumer, not a second product

This is the same format rendered into a different, more universal target. It imports no
third-party code and ships none — it only writes a `SKILL.md` whose body comes from the pack's
own author-authored substance. The point is **reach**: a pack should plug into the tool you
already use, whether that is `vet`, a bare Markdown reader, or your own adapter
(see [`docs/writing-adapters.md`](../docs/writing-adapters.md)).

## The honest limit

`emit-skill-bundle` writes opened verbatim guides as cleartext into `SKILL.md`, because that is
what a Markdown reader consumes. Once rendered, those guides go into a model prompt in the clear.
The package's protection did its work *at the boundary* — provenance, license acceptance, and
per-open attribution — and provides no confidentiality after a licensed consumer opens it. This
is the format's deliberate "lock, not a vault" posture, identical to the `vet` adapter's.
