# Security policy

## Supported versions

Only the newest tagged release receives security fixes. Run the newest image by
digest.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Report it privately at
<https://github.com/take-back-control/matrix-botfather/security/advisories/new> with:

- the affected version or commit;
- the preconditions and the security impact;
- a minimal reproduction; and
- any suggested fix.

Do not include real access tokens, client secrets or Matrix IDs in a report.

## Scope

This policy covers the Rust service, the Docker image and the CI and release
definitions in this repository. The service signs in to Matrix as one bot
account, obeys commands only from an allow-list of Matrix IDs, and holds a MAS
admin OAuth client credential that can create and deactivate accounts and mint
tokens on the homeserver.

Protected assets are botfather's own access token, the MAS admin client secret,
the store pepper and the encrypted store it protects, the bot tokens it mints
(delivered once, into an encrypted one-to-one room), and the integrity of the
managed-bot list in its account data.

Vulnerabilities in Synapse, Matrix Authentication Service, the Matrix SDK, a
Matrix client or the orchestrator belong upstream.
