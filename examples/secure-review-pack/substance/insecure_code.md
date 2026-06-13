# Guide: insecure_code

Original demonstration content. Reason about the diff as an attacker would: assume every
value that crosses a trust boundary is hostile until the code proves otherwise, and flag the
first place that assumption is violated.

- **Injection at any interpreter boundary.** Wherever caller-influenced data reaches a SQL
  engine, a shell, an HTML/template renderer, an LDAP/XPath query, or an `eval`-like sink,
  require a parameterized or escaped path. Flag string concatenation or interpolation that
  builds the command/query/markup from untrusted parts. The signal is *data crossing into a
  language*, not the specific language.
- **Deserialization of untrusted bytes.** Flag native-object deserializers (pickle, Java
  serialization, YAML unsafe-load, `Marshal`) fed by data the caller can influence. Prefer a
  data-only format with a fixed schema.
- **Server-side request forgery.** Flag outbound requests whose host/URL derives from input
  without an allowlist; an attacker reaches internal services and metadata endpoints through
  it.
- **Weak or misused cryptography.** Flag MD5/SHA-1 used for integrity or signatures, ECB
  mode, static IVs/nonces, hand-rolled token comparison that leaks timing, and secrets
  derived from low-entropy material. Prefer a vetted high-level primitive over assembling one.
- **Authorization that depends on the client.** Flag access decisions made from a value the
  client supplies (a role in a request body, a hidden field, a JWT claim that is read but not
  verified). The server must re-derive authority from a trusted source.
- **Path and resource traversal.** Flag file paths joined from input without normalization
  and containment under an intended root.

For each finding, name the trust boundary crossed, the sink reached, and the concrete input
that reaches it. Do not flag code the diff is already deleting, and do not speculate about a
sink you cannot see exercised — point at the specific lines.
