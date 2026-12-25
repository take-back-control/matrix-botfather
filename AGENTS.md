# matrix-botfather

A Matrix bot (not an MCP server) that creates and manages bot accounts on a
Synapse + Matrix Authentication Service (MAS) homeserver.
User-facing docs: `README.md`. Checks to run before a commit:
[CONTRIBUTING.md](CONTRIBUTING.md).

## CI and releases

CI runs on GitHub Actions (`.github/workflows/`):

- `ci.yml` — every push and pull request: fmt, clippy `-D warnings`, tests,
  OSV, `cargo deny check`, then a local image build scanned with Trivy. Nothing is pushed.
- `release.yml` — a `vX.Y.Z` tag on `main` only. The tag must equal the
  `version` in `Cargo.toml` and be an ancestor of `main`. The image is built
  once into an OCI archive, scanned, then published by digest to
  `ghcr.io/take-back-control/matrix-botfather`, signed with cosign, and the
  GitHub release takes its notes from the matching `CHANGELOG.md` section.
- `advisories.yml` — daily OSV and `cargo deny check`.

The Rust toolchain is pinned in three places that must agree: `rust-version`
in `Cargo.toml`, `RUST_VERSION` in the `Dockerfile`, and `toolchain:` in the
workflows. matrix-sdk 0.20 needs rustc 1.96 or newer; the pin is 1.98.0. Pin an
exact version, never `stable`: with `-D warnings` a new clippy release reds
untouched code.

## Known pitfalls

### The advisory checks go red with no source change

The advisory databases move, so a check can turn red on an unchanged tree.
Transitive advisories usually clear with a lockfile bump
(`cargo update -p <crate>`). In `ci.yml` OSV runs before `cargo deny` and the job
stops at the first failure, so an OSV failure hides what `deny` would have said.

### Commands run inside the sync future

Dropping `Bot::run` cuts off the running command, for example between creating an
account and saving it. Shutdown therefore waits for `Bot::finish_command` first.

### The first sync of an empty store returns old messages

Without a sync token the homeserver sends recent history, and event handlers run
for it. `Bot::run` therefore adds the message handler only after that sync.

### Replies are Markdown, and Markdown passes HTML through

Put `<placeholders>` in backticks, and text from a server in `code()` or a plain
text message. Clients remove unknown tags.

### matrix-sdk 0.20

- Keep the `rustls-aws-lc-rs` feature. The SDK uses reqwest without a crypto
  provider, and without it the first `Client::build` panics.
  `the_bot_builds_against_an_https_homeserver` covers this.
- Older ruma (< 0.18) panics on an over-long content URI server name or key ID
  algorithm (RUSTSEC-2026-0588 / -0589). With `panic = "abort"` in release that
  is a process exit, so do not downgrade.
