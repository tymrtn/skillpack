# Guide: hardcoded_secret

Original demonstration content. A secret is any value that grants access if disclosed:
API keys, database passwords, signing/private keys, OAuth client secrets, session-signing
keys, cloud access keys, webhook signing secrets, and long-lived bearer tokens.

- **Flag literal secrets in tracked files.** Any of the above appearing as a string literal
  in source, config committed to the repo, infrastructure-as-code, notebooks, test fixtures,
  or CI definitions. A value placed in a file the diff adds to version control is the case to
  catch, even when it is "just for tests."
- **Distinguish a secret from a public identifier.** A client ID, a public key, a publishable
  (anon) key, or a non-sensitive endpoint is not a finding on its own. The test is whether
  disclosure grants access or forgeability. When unsure, treat high-entropy random-looking
  strings adjacent to auth code as secrets.
- **Watch for the move from env to literal.** Flag a diff that replaces an environment-
  variable or secret-manager lookup with an inline constant — that is a regression even if no
  new key is introduced.
- **Catch the near-misses.** Base64- or hex-encoded blobs that decode to credentials;
  connection strings with an embedded password; private-key PEM headers
  (`-----BEGIN ... PRIVATE KEY-----`); `.env` files added to the tree.
- **Remediation direction.** Recommend reading the value from the environment or a secrets
  manager, adding the file to ignore rules, and — because git history retains it — rotating
  any secret that was ever committed, not merely deleting the line.

Report the file and line, what the value grants, and whether it entered version control in
this diff. Do not flag obvious placeholders (`xxx`, `changeme`, `<your-key-here>`) as live
secrets, though a placeholder wired into a real auth path is still worth a note.
