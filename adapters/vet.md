# Interop: a compiled skill package → Imbue `vet`

This shows how a compiled skill package interoperates with [Imbue `vet`](https://github.com/imbue-ai/vet)
through `vet`'s own **documented, public** extension point — no `vet` code is imported,
bundled, or modified, and none of `vet`'s guide content is redistributed.

## The seam `vet` already provides

`vet` lets a user override any issue guide via a `guides.toml` file, discovered at
`.vet/guides.toml` (project) or `~/.config/vet/guides.toml` (global). Each section is keyed by
an issue code and supports `prefix`, `suffix`, or `replace`. At runtime `vet` merges those
over its built-in guides before it runs its checks. That merge point is the documented place a
third party is invited to contribute guide text — which is exactly where a compiled pack plugs
in, as **data**, not as a code dependency.

## Rendering a pack into that seam

```bash
# 1. Compile the example pack (one-time, by the pack's author).
skillpack keygen --out author.key
skillpack pack examples/secure-review-pack --key author.key --created 2026-06-13 \
    --out secure-review.skillpack --custodial-out custodial-keys.json

# 2. Anyone can inspect the open surface without the license or keys.
skillpack inspect secure-review.skillpack

# 3. A license holder renders the pack into vet's format. The custodial class needs the key
#    the author released; the bundled-key class does not.
skillpack emit-vet-guides secure-review.skillpack \
    --accept-license --custodial-keys custodial-keys.json > .vet/guides.toml

# 4. vet now consumes the rendered guides through its normal mechanism.
vet "implement X without breaking Y"
```

## Why this respects `vet`'s AGPL-3.0 and its open ethos

- **No derivative of `vet`.** This repo neither imports nor vendors `vet`; it emits the
  `guides.toml` *schema* that `vet` documents publicly. Interoperating with a documented data
  interface is not creating a derivative work of the program behind it.
- **No redistribution of `vet`'s guides.** The guide text rendered here is authored in this
  repo (`examples/secure-review-pack/substance/`). `vet`'s own AGPL-licensed guide corpus is
  never copied, compiled, or shipped.
- **`vet` should stay open.** Its community-contributed guides, trust, and no-data-collection
  stance are the point. This demo is not an argument to close `vet`; it shows the *third
  distribution option* for a different author — one whose review method is the saleable
  product and who therefore cannot ship it as naked source.

## The honest limit

`emit-vet-guides` opens the verbatim guide and writes it as cleartext into `guides.toml`,
because that is the only thing `vet` can consume. Once rendered, the guide goes into a model
prompt in the clear. The package's protection did its work *at the boundary* — provenance,
license acceptance, and per-open attribution — and provides no confidentiality after the
licensed consumer opens it. This is the format's deliberate "lock, not a vault" posture.
