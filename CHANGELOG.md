# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-27

### Added

- `--check-config` checks the settings and prints who may use the bot, without starting it.

### Changed

- An unknown command-line option stops the start.

## [0.3.0] - 2026-12-25

### Added

- botfather cross-signs its own device. Clients that share keys only with cross-signed devices could not use it.

### Changed

- The server is compiled for speed instead of size, so requests need less computing time and the program is larger.
- A `newbot` conversation ends after 10 minutes without an answer. A command sent days later used to be taken as the bot's name or username.
- `newbot` with a username or avatar but no name, or with `--avatar` but no URL, replies with the usage. It used to drop those arguments.

### Fixed

- The README commands that create botfather's account use the arguments `mas-cli` accepts, and say where `BOTFATHER_DEVICE_ID` comes from.
- Usage hints show `<bot>` and the other placeholders. Clients used to remove them as unknown HTML tags.
- An HTML error page from a server is shown as text in a reply.
- `/health` no longer reports 503 for up to 30 seconds after a restart or a sync error when there are no new messages.
- With an empty store, botfather no longer runs old commands from the room history again.
- A failed join is tried again, also after a restart. The invite used to stay unanswered.
- The `newbot` conversation does not accept a command such as `help` as a username.
- Failed commands count as `error` in `botfather_commands_total`, and failed token, revoke and delete operations in `botfather_provision_total`.
- `mybots` splits a long list into several messages. A list of a few hundred bots was too large to send.

## [0.2.0] - 2026-12-23

### Before you upgrade

- Set `BOTFATHER_ACCOUNT_DATA_TYPE` to the account-data event type your installation already uses. Without it botfather reads the new default type, `io.github.take-back-control.botfather.managed_bots`, and starts with an empty bot list.
- If `OTEL_EXPORTER_OTLP_ENDPOINT` starts with `https://`, change it to an `http://` endpoint. Otherwise trace export is off, with a message on stderr. Traces used to go to an `https://` endpoint unencrypted.

### Security

- matrix-sdk 0.20.1 and ruma 0.18 (RUSTSEC-2026-0588, RUSTSEC-2026-0589, RUSTSEC-2026-0699 to -0704) and opentelemetry_sdk 0.32.1 (GHSA-w9wp-h8wv-79jx).

### Added

- `BOTFATHER_ACCOUNT_DATA_TYPE` sets the account-data event type of the managed-bot list.
- The log says who sent each command that manages a bot.

### Changed

- `<bot>` is only a username or Matrix ID, no longer a display name. `deletebot Weekly Digest` used to delete a different bot named `Weekly`.
- Health checks are no longer logged or traced.
- The image is based on Debian 13 distroless.
- Building from source needs Rust 1.98.

### Removed

- The `setdescription` command. It stored nothing.

### Fixed

- `newbot`, `token` and `revoke` check that the room may receive a token before they change anything. They used to create the account or replace the token first and then withhold it.
- A failed read of the managed-bot list stops the command with an error. It used to count as an empty list, which the next `newbot` saved over the real one.
- `setname` and `setuserpic` no longer invalidate the bot's token.
- `newbot` deactivates the account it created when it cannot create the token or save the bot to the list. In the second case it also revokes the token.
- `newbot` says so when it could not set the display name or the avatar.
- `newbot` refuses an unusable username such as `???`. It used to make one from the display name instead.
- The `newbot` conversation asks again when a username is taken, unusable or contains spaces.
- On SIGTERM the bot finishes the running command, for up to 8 seconds, before it exits.
- The process exits with an error when the homeserver rejects the bot's own access token. It used to keep running without answering anyone.
- A long error page with non-ASCII text from MAS or the homeserver no longer crashes the bot.
- An avatar download stops at 8 MiB. The limit used to apply only after the whole file was in memory.
- The `setuserpic` usage hint asks for an `https://` URL. It used to offer `mxc://`, which was always refused.
- An IPv6 `POD_IP` no longer stops the bot from starting.
- `/health` reports the version in an image built without `APP_VERSION`.
- The image's `/data` directory belongs to the non-root user, so a new named volume is writable.
