# secure-review-pack — interface

This is the always-open face of the package. It stays cleartext in every protection tier so
that discovery, audit, and routing keep working even when the substance is sealed.

## What this pack does

Provides two code-review guides for a coding agent to apply after a change, each addressing a
vet issue code:

- **`insecure_code`** — flags common application-security defects introduced by a diff
  (injection, unsafe deserialization, weak crypto, SSRF, and similar classes).
- **`hardcoded_secret`** — credentials, keys, and tokens in source (custodial; category only).

## How it is protected

| class | tier | key custody | representations |
|-------|------|-------------|-----------------|
| `insecure_code` | bundled-key (obfuscation) | bundled in artifact | verbatim + derived |
| `hardcoded_secret` | custodial | author-held | verbatim + derived |

A consumer can always read this interface and each class's **derived** representation (a
one-line summary plus a keyword index) to decide whether the guide is relevant. Reading the
**verbatim** guide requires accepting the license, and — for `hardcoded_secret` — a key from
the author.

## How to consume it with vet

Render the pack into vet's `guides.toml` schema and point vet at it; see
[`adapters/vet.md`](../../adapters/vet.md).
