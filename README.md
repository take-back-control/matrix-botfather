# matrix-botfather

A Matrix bot that creates and manages bot accounts on your self-hosted homeserver
(Synapse with Matrix Authentication Service), on behalf of the people you allow.

Part of [Take Back Control](https://github.com/take-back-control): self-hosted
services for things you run or own. This one is a Matrix bot, not an MCP server:
you talk to it in any Matrix client, and an AI assistant can talk to it through a
Matrix MCP server.

## What it can do

It works like Telegram's BotFather. Send it a command in a direct message. A
leading `/` is optional; clients such as Element treat `/` as their own command
prefix, so type commands without it.

| Command | Access | What it does |
|---|---|---|
| `help`, `start` | read | Show the command list or a greeting. |
| `cancel` | read | Abort the current `newbot` conversation. |
| `mybots` (`list`) | read | List the bots botfather created and still tracks. |
| `newbot` (`create`) | write · additive | Create a bot. With no arguments it asks for a name, then a username; the conversation ends after 10 minutes without an answer. One-shot form: `newbot <Name> [@username] [--avatar <https-url>]`. Usernames must end in `bot`; `bot` is appended if missing. Replies with the new access token. |
| `token <bot>` | write · destructive | Mint a fresh access token for a bot. The previous token stops working: MAS shows a token only once, so an old one cannot be shown again. |
| `revoke <bot>` (`rotate`) | write · destructive | Revoke the bot's current token and return a new one. |
| `deletebot <bot>` (`delete`) | write · destructive | Revoke the bot's token and deactivate its account. It acts at once; there is no confirmation step. |
| `setname <bot> <name>` | write · destructive | Replace the bot's display name. |
| `setuserpic <bot> <https-url>` (`setavatar`) | write · destructive | Fetch an image and replace the bot's avatar. |

`<bot>` is the username or full Matrix ID of a bot botfather tracks, as shown by
`mybots`. Every command is checked against an allow-list of full Matrix IDs;
messages and invites from anyone else are ignored.

Tokens are sent only into an encrypted room whose only members are botfather and
the person who asked. Anywhere else `newbot`, `token` and `revoke` change nothing
and botfather asks for an encrypted direct message.

## Quick start

```sh
docker run --rm --platform linux/amd64 -p 8080:8080 --env-file .env -v botfather-store:/data ghcr.io/take-back-control/matrix-botfather:latest
```

[`.env.example`](.env.example) lists every variable; copy it to `.env` and fill it in first.
The image is `linux/amd64` only. On an ARM machine, such as an Apple silicon Mac, Docker has to emulate it.

Before the first start:

1. Enable the MAS Admin API (the `adminapi` listener resource) and register an
   admin OAuth client for botfather in the MAS configuration:

   ```yaml
   clients:
     - client_id: <botfather-admin-client-id> # a ULID
       client_auth_method: client_secret_basic
       client_secret: <BOTFATHER_MAS_ADMIN_CLIENT_SECRET>
   policy:
     data:
       admin_clients:
         - <botfather-admin-client-id> # allows the urn:mas:admin scope
   ```

2. Create botfather's own account and access token with `mas-cli`:

   ```sh
   mas-cli manage register-user --yes --display-name "BotFather" botfather
   mas-cli manage issue-compatibility-token botfather BOTFATHER1
   ```

   The second command prints the value for `BOTFATHER_ACCESS_TOKEN`. Its last
   argument is a device ID of your choice, the value for `BOTFATHER_DEVICE_ID`.

3. Set the variables below, start the container, then invite botfather to an
   encrypted direct message from an allow-listed account.

## Connecting a client

| Client | How |
|---|---|
| Element or any Matrix client | Start an encrypted direct message with botfather's Matrix ID and send `help`. |
| An AI assistant | Through any Matrix MCP server that can send messages as you; the assistant sends the same commands. |

## Authentication

botfather signs in to Matrix with its own long-lived access token and device ID.
It calls the MAS Admin API with an OAuth 2.0 `client_credentials` grant (HTTP
Basic client authentication, scope `urn:mas:admin`) and keeps the short-lived
admin token in memory only. New bot tokens are MAS personal sessions with the
Matrix client API scope plus a per-bot device scope.

It stores its Matrix state and encryption keys in an encrypted SQLite store
under `BOTFATHER_STORE_DIR`; the store passphrase is derived with HKDF-SHA256
from `BOTFATHER_STORE_PEPPER`. The list of managed bots (Matrix IDs, MAS user
and session IDs, who created them, when) is kept in global account data on
botfather's own account. Bot tokens are never stored.

botfather cross-signs its own device, because clients can refuse to share keys
with unsigned devices. It creates the cross-signing identity on the first start
and keeps the keys only in its store. If the account already has an identity from
elsewhere, for example after the store was lost, botfather does not replace it
and logs an error.

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `BOTFATHER_HOMESERVER_URL` | yes | — | Synapse client API base URL, e.g. `https://matrix.example.org`. |
| `BOTFATHER_SERVER_NAME` | yes | — | Homeserver name, the part after `:` in Matrix IDs, e.g. `example.org`. |
| `BOTFATHER_MAS_ISSUER` | yes | — | MAS base URL, e.g. `https://auth.example.org`. |
| `BOTFATHER_MXID` | yes | — | botfather's own Matrix ID, e.g. `@botfather:example.org`. |
| `BOTFATHER_DEVICE_ID` | yes | — | Device ID of botfather's bootstrap token. |
| `BOTFATHER_ACCESS_TOKEN` | yes | — | botfather's own long-lived access token. Secret. |
| `BOTFATHER_MAS_ADMIN_CLIENT_ID` | yes | — | Client ID of the MAS admin OAuth client. |
| `BOTFATHER_MAS_ADMIN_CLIENT_SECRET` | yes | — | Its client secret. Grants `urn:mas:admin`. Secret. |
| `BOTFATHER_STORE_DIR` | yes | — | Directory for the encrypted Matrix store. Use persistent storage. |
| `BOTFATHER_STORE_PEPPER` | yes | — | Secret input for the store passphrase. Changing it makes the existing store unreadable. |
| `BOTFATHER_ALLOWLIST` | no | empty | Comma-separated full Matrix IDs allowed to command botfather. Empty means nobody. |
| `BOTFATHER_BOT_TOKEN_SCOPE` | no | `urn:matrix:org.matrix.msc2967.client:api:*` | Scope for minted bot tokens; the device scope is appended. |
| `BOTFATHER_ACCOUNT_DATA_TYPE` | no | `io.github.take-back-control.botfather.managed_bots` | Account-data event type that holds the managed-bot list. Changing it on an existing deployment starts from an empty list. |
| `BOTFATHER_BIND_ADDR` | no | `0.0.0.0:8080` | Listener for `/health`. |
| `BOTFATHER_METRICS_BIND_ADDR` | no | `POD_IP:9090` if `POD_IP` is set, else `127.0.0.1:9090` | Listener for `/metrics`. |
| `POD_IP` | no | — | Used for the metrics listener when `BOTFATHER_METRICS_BIND_ADDR` is unset. |
| `BOTFATHER_LOG_FORMAT` | no | compact text | `json` for JSON logs. |
| `RUST_LOG` | no | `info` | Log filter. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | — | Enables OpenTelemetry trace export over OTLP/gRPC. Only `http://` endpoints are supported. Traces cover the Matrix SDK, not single commands. |

To check your settings without starting the bot:

```sh
docker run --rm --platform linux/amd64 --env-file .env ghcr.io/take-back-control/matrix-botfather:latest --check-config
```

## Security

- **Who it obeys:** only the Matrix IDs in `BOTFATHER_ALLOWLIST`, matched
  exactly. It joins rooms only when invited by an allow-listed account.
  Everyone on the list controls every bot, including new tokens for bots someone
  else created.
- **Token delivery:** only into an encrypted room with botfather and the
  requester as the only members. Otherwise it refuses.
- **Avatar fetching:** `https://` only, no redirects, at most 8 MiB, and never
  from loopback, private, link-local or unspecified addresses.
- **Created bots** get no Synapse admin rights.
- **HTTP:** only `/health` and `/metrics`; there is no command interface over
  HTTP. Do not run with `RUST_LOG=debug` in production: the Matrix SDK logs
  request details at debug level.
- **Secrets:** access tokens and the admin client secret are redacted from
  debug output.
- **Image:** distroless, non-root, digest-pinned base; every release image is
  scanned with Trivy before it is published.
- Report vulnerabilities privately: see [SECURITY.md](SECURITY.md).

## Operations

Health: `GET /health` on `BOTFATHER_BIND_ADDR` returns the version and
`matrix_sync` status, with HTTP 503 before the first Matrix sync and while sync fails.
Metrics: `GET /metrics` on `BOTFATHER_METRICS_BIND_ADDR` (Prometheus):
`botfather_commands_total`, `botfather_provision_total`, `botfather_sync_up`,
`botfather_managed_bots`.

## Compatibility

| | |
|---|---|
| Matrix SDK | matrix-sdk 0.20.1 (ruma 0.18), end-to-end encryption on |
| Homeserver | Synapse with MAS delegated auth (MSC3861); MAS 1.17 or later for the Admin API `personal-sessions` endpoints |
| Rust | 1.98 |

## Development

Build and test commands: [CONTRIBUTING.md](CONTRIBUTING.md). Contributor
and release notes: [AGENTS.md](AGENTS.md).

## License

MIT (SPDX `MIT`). The copyright holder is named in [LICENSE](LICENSE).
