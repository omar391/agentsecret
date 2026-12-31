# AgentSecret

AgentSecret is a policy-bound secret broker for AI agents and developer tooling.
By default an agent never receives a raw provider credential. Instead it asks the
broker to perform an approved operation; the broker resolves the credential inside
a trusted boundary, enforces the owner's policy, injects the secret into an
allowlisted request, and returns a bounded, scrubbed result. The owner can make an
exception for one alias at a time: see [Handing a key to an agent](#handing-a-key-to-an-agent).

This repository is the self-hostable product: a platform-neutral core, a Node
HTTP server with durable local SQLite storage, the React dashboard, the
standalone CLI and MCP companion, provider integrations, protocol utilities
and the Rust execution supervisor.

## Architecture

The same `handleApplicationRequest` core serves every deployment. A host
supplies a small set of explicit adapters — registry storage, account
authority, transactional storage, alarms, background work, assets and outbound
transport — so the product rules exist exactly once. The public Node server
implements those adapters over `node:http` and `node:sqlite`; a private
Cloudflare Worker wrapper supplies the same core over Durable Objects and Turso
(that wrapper is not part of this public repository).

Agent sessions authenticate with DPoP (Demonstrating Proof of Possession)
bound to the exact method and URL, and every account's authority state is
isolated per tenant. Results are reference-only: secret values are not returned
to the caller, only bounded metadata and scrubbed upstream responses. Credential
release, which the owner must turn on for an alias, is the one exception.

## Self-hosting

Requires Node.js 22 or newer.

```sh
npm ci
npm --prefix web ci
npm run build
```

Configure the deployment through environment variables and run the Node server:

```sh
export AGENTSECRET_DATA_DIR=./data
export PUBLIC_ORIGIN=http://localhost:8787
export VAULT_KEYS='{"v1":"<base64 32-byte key>"}'
export VAULT_ACTIVE_KEY=v1
# Provider credentials, for example:
export GITHUB_OAUTH_CLIENT_ID=...
export GITHUB_OAUTH_CLIENT_SECRET=...
export GOOGLE_OIDC_CLIENT_ID=...
export GOOGLE_OIDC_CLIENT_SECRET=...
npm run serve
```

`npm run serve` starts the dashboard and API on `AGENTSECRET_PORT` (default 8787) under `AGENTSECRET_DATA_DIR`. A SQLite transaction lock rejects a second
process sharing the same data directory, registry migrations are applied once
on start, and durable scheduled recovery resumes after restart. See
`src/server/index.ts` for the full set of forwarded environment variables.

`OAUTH_CLIENTS` maps OAuth client IDs to their registered HTTPS `redirectUris`.
Set the JSON field `"connector": true` on a client to enable hosted MCP Bearer
access when it requests `resource=<PUBLIC_ORIGIN>/mcp`. Clients without this
setting continue to use DPoP.

```sh
export OAUTH_CLIENTS='{"example-connector":{"redirectUris":["https://client.example/callback"],"connector":true}}'
```

Public MCP clients can register at `POST /oauth/register` with a JSON body.
Supply `redirect_uris` and set `token_endpoint_auth_method` to `none`.
The endpoint issues a public client ID for authorization-code and refresh-token
grants. Authorization requires S256 PKCE and `resource=<PUBLIC_ORIGIN>/mcp`.
Request `secrets:read`, `secrets:proxy`, or both. HTTPS callbacks match exactly.
HTTP callbacks may use `127.0.0.1`, `[::1]` or `localhost`. Only the port may
vary at authorization, and the token exchange uses the exact callback from
authorization. Consent shows the client name and callback host and marks
public clients as unverified.

Registration accepts at most 8 KiB, eight callback URLs of up to 2,048
characters each, and a client name of up to 120 characters. The registry
admits up to 10 requests per trusted peer per minute and holds up to 50
live registrations per peer and 1,000 globally. Registrations expire after seven days of
inactivity. Code and refresh exchanges recheck the registration before
issuing tokens. The Node server uses the socket peer for registration
limits by default. Set `NODE_TRUSTED_PROXY_IPS` to a comma-separated list of
immediate proxy IPs to use the last address in `X-Forwarded-For`. Each
trusted proxy must overwrite that header with its client address or append
the address it observed.

`CIMD_ALLOWED_HOSTS` enables HTTPS Client ID Metadata Documents on a
comma-separated list of exact hostnames on port 443. Use
`CIMD_ALLOWED_ORIGINS` for exact HTTPS origins on other ports. General
discovery advertises dynamic registration. Set `CIMD_ADVERTISED_ISSUER` to the
exact issuer URL to advertise CIMD for that issuer.
The client ID URL must have a non-root path and the JSON document must
repeat the exact URL as `client_id`. Supply the same public client metadata
as for registration. The Node server uses address-pinned public HTTPS with
a five-second deadline, an 8 KiB response limit, and a 60-second cache.
Up to four distinct lookups per tenant and 16 globally may be in flight.
Redirects from the document server are refused.

Other hosts must apply registry migration `0007_oauth_client_registrations`
and supply the trusted client IP to `handleApplicationRequest`. The shared
registry adapter handles atomic rate admission, expired-row cleanup and
capacity-checked insertion, live lookup, and expiry renewal. The optional
`CIMD_FETCH` adapter must be available to both the application and the
account authority. It must pin public addresses through TLS, reject
redirects, enforce the response cap, and cancel when the supplied signal
aborts.

Turso registry migrations are forward-only. During an application rollback,
retain the forward migration bundle and use its migration runner for the
upgraded database. The runner rejects applied migration IDs that are missing
from its bundle.

## Providers

AgentSecret integrates with customer-controlled vault and secret providers.
The supported modes are Bitwarden Secrets Manager, Bitwarden Password Manager,
1Password service accounts and LastPass. Provider write and read capabilities
vary by mode and are reported per alias; unsupported operations fail closed
rather than silently degrading. 1Password Connect is deferred.

A Bitwarden Secrets Manager connection needs only a machine-account access token.
When it sees no project, AgentSecret creates one named `agentsecret`; the account
can then write to it. With one project, that one is used unchanged, so a
read-only account stays read-only. With several, new keys go to the one named
`agentsecret`, which is created at the first write if there is none.

## CLI and MCP

The MIT-licensed standalone CLI (`bin/agentsecret.js`, built to
`dist/cli.mjs`) and the MCP companion let agents and scripts call the broker
over HTTP with DPoP. A ready-to-use agent skill ships in
`skills/agentsecret-cli`.

### What an agent sees in a reply

By default an agent gets only the upstream status. The owner can turn on **Full
replies** for an alias under Policies. MCP and `agentsecret request` then return
the whole JSON reply, nested values included, up to 512 KiB. A reply that contains
the key in any known encoding, or a well-known credential format, is refused. Text
under names such as `password` or `session_id`, and long random-looking words, are
replaced with a `[REDACTED:...]` marker and counted in `redactionsCount`. Other
private data in the reply does reach the agent.

### Handing a key to an agent

Some programs need the key itself, for example in an environment variable. The
owner can turn on **Hand over key** for an alias under Policies. It is off by
default and existing aliases are unchanged.

> **Trade-off.** An agent that receives a key can read it, copy it and send it
> anywhere, and so can every program in its container. The alias's domain, method
> and path limits no longer hold it back. Revoking the agent stops new handovers but
> does not take the key back: only changing the key at its provider does. Prefer
> requests through the broker, and use a separate key with a spending limit for
> cloud agents.

With that setting on, there are two ways to get the key. Each also needs the
owner's approval, and each handover is recorded in the audit log.

1. **A CLI login.** The owner ticks "Allow this login to receive these keys" on the
   approval page. The right lasts as long as the login.

   ```sh
   agentsecret login --server <origin> --device --release --tenant <id> --aliases AA_API
   agentsecret credential exec --alias AA_API --env ARTIFICIAL_ANALYSIS_API_KEY -- npm start
   agentsecret credential issue --alias AA_API --out-file /tmp/aa-key   # new 0600 file
   ```

2. **The hosted MCP connector.** A key returned by a tool would land in the model's
   context and the chat transcript, so the tool returns a one-time code instead. The
   code works for five minutes and only with a key that the CLI made in the agent's
   own container, so reading it in the transcript is not enough. No CLI login is
   needed. The owner approves once per alias and connection, separately from
   approving requests.

   ```sh
   agentsecret credential key        # prints recipient_key
   # MCP: request_secret_pickup {"secret_alias":"AA_API","recipient_key":"..."} -> pickup_code
   agentsecret credential pickup --server <origin> --recipient <recipient_key> \
     --code <pickup_code> --env ARTIFICIAL_ANALYSIS_API_KEY -- npm start
   ```

Changing either setting changes the alias's policy, so agents already connected to
it must be approved again. Keys that stay on the owner's device (Bitwarden Password
Manager, 1Password service accounts and LastPass) cannot be handed over. CI jobs
keep their own path: `--workload` with a release trust rule and the alias's
`release` setting.

On Macs with Apple silicon, `agentsecret daemon` runs a separate local service that
adds AI keys to requests under grants approved with Touch ID, so programs never
hold the key. `daemon setup` installs it and `daemon add` stores a new key. See
[docs/mac-daemon.md](docs/mac-daemon.md).

## Rust supervisor

`native/agentsecret-supervisor` is an MIT-licensed Rust tool that plans and
stages execution for the Docker Sandboxes backend. The `agentsecret run`
command remains disabled until the packaged runtime and strict credential
mediation pass independent qualification; the supervisor and its tests are
included so that qualification can be reproduced from source.

## License

The server, shared core and dashboard UI are licensed under the GNU Affero
General Public License, version 3 only, with a commercial alternative; see
[LICENSE-AGPL.md](LICENSE-AGPL.md), [NOTICE.md](NOTICE.md) and
[COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md). The CLI, MCP client utilities,
protocol helpers in [protocol/](protocol/) and the Rust supervisor in
[native/agentsecret-supervisor](native/agentsecret-supervisor) are licensed
under the MIT license ([protocol/LICENSE-MIT.md](protocol/LICENSE-MIT.md)).

Network users of the AGPL components are entitled to the Corresponding Source
of the exact version serving them; see [docs/source-access.md](docs/source-access.md).

## Documentation

- [docs/source-access.md](docs/source-access.md) — AGPL section 13 source access
- [docs/cli-release.md](docs/cli-release.md) — verifying an attested CLI release
- [docs/mac-daemon.md](docs/mac-daemon.md) — the Mac daemon: install, use and limits
- [docs/mac-daemon-acceptance.md](docs/mac-daemon-acceptance.md) — first use of the Mac daemon, step by step

## Checks

```sh
npm run typecheck
npm test
npm run build
trunk check --ci --all
```

The test suite runs the platform-neutral unit harness, the Node/SQLite server
conformance suite, the Turso registry adapter suite and the local-security
provider/CLI suites against synthetic fixtures. Live provider, host and
runtime acceptance are tracked separately and are not implied by these tests.
