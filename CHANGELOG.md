# Changelog

All notable changes to Arc Relay (formerly MCP Wrangler) are documented here.

## [Unreleased]

## [0.1.10]

### Security
- A sign-in works only on the tool server it was approved for. The consent page names that server, or says that the sign-in is for all of them.
- A sign-in for another address than this relay is refused.
- See [Upgrade to 0.1.10](docs/upgrading-0.1.10.md).

## [0.1.9] - 2027-01-01

### Security
- Return addresses of OAuth clients are checked at registration, on the consent page and at approval. The consent page names the destination, and the approval page no longer navigates by script.
- The address after a login always stays on this relay.
- The server catalog shows results as text and never builds HTML from them.
- A refresh token works once, also when it is used several times at the same moment, and the client secret is checked on refresh.
- An approval needs a valid PKCE challenge, and tokens always have the scope `mcp`.
- A device sign-in can be approved once, also when two approvals arrive at the same moment.
- Client registration and device sign-in are limited per address, and clients that nobody approves are removed after 7 days.
- Archive tokens and webhook addresses are encrypted in the database, session ids are stored as hashes, and database files are readable only for the account that runs the relay. The archive token is no longer sent to the browser.
- A user who must change the password does so before approving a client or a device.
- Subscriptions and resource templates follow the profile, and so do the endpoint lists in the web UI and the API.
- Requests to other servers follow redirects only on the same host and port, and discovered sign-in addresses must be public. Saving the archive settings also repairs queued messages that hold an old token.
- The API checks the type and the addresses of a server config.
- See [Upgrade to 0.1.9](docs/upgrading-0.1.9.md).

### Fixed
- Clients may use `http://[::1]` as return address.

## [0.1.8] - 2026-12-28

### Security
- Every message to a tool server is checked and run through the middleware, also a message without an id. The request log covers messages without an id too; allowed connection and list messages stay out of it, as before. A request without an id is refused, and of the notifications only `notifications/initialized` is forwarded.
- The login limit uses the address of the connection. `X-Forwarded-For` counts only when it comes from a proxy listed in the new setting `server.trusted_proxies` (`ARC_RELAY_TRUSTED_PROXIES`).
- Owners who run Arc Relay behind a reverse proxy should set `ARC_RELAY_TRUSTED_PROXIES`. See [Upgrade to 0.1.8](docs/upgrading-0.1.8.md).

## [0.1.7] - 2026-12-28

### Security
- Restrict stored server settings to administrator browser sessions and enforce current user roles and profiles on new requests.
- Tool, resource and prompt permissions are checked on every message, completions for prompts included. A request that does not clearly name one endpoint is refused for users who are not administrators.
- Stored server settings are masked in the error results of tools.
- Preserve stored OAuth settings during metadata updates and keep authorization bound to the intended server and user.
- Owners should upgrade before replacing potentially exposed server credentials. See [Upgrade to 0.1.7](docs/upgrading-0.1.7.md).

### Added
- **Stateful archive handoff** - "Set up the Comma Compliance Archive" flow now mints a server-side nonce before opening the compliance popup and validates it on the return trip
  - Without the nonce, any crafted `#mw-archive?...` fragment on an authenticated page could silently reconfigure archive credentials
  - New endpoints: `POST /api/archive/handoff/begin`, `POST /api/archive/handoff/complete`
  - In-memory nonce store with 10-minute TTL, bound to the initiating admin session
  - Fragment values are never applied directly from the browser; the client posts them to `/complete` where server-side validation is authoritative
  - See `docs/archive-handoff.md` for the protocol specification
- **Envelope schema v2** - NaCl Box archive envelopes now include `version` and `kid` (key fingerprint) fields
  - `version: "nacl-box-v1"` lets receivers dispatch on the version, not the presence of a ciphertext field
  - `kid = base64(blake2b-256(recipient_pub)[:8])` lets receivers route decryption through multiple keys during rotation
  - Shared `sealArchivePayload` helper - real traffic and synchronous test deliveries go through the same sealing code
  - Schema documented in `docs/archive-envelope.md`
- **Envelope encryption UI** - archive config section shows an "Envelope encrypted" indicator with fingerprint when a recipient key is configured, and a "Remove encryption" button for explicit plaintext downgrade
- `ValidateArchiveConfig` is extracted as a public function and called at save time
  - Rejects non-https URLs unless the host is localhost/loopback
  - Rejects unknown `auth_type` or `include` values
  - Rejects malformed `nacl_recipient_key` values before they reach the enqueue path
- **Tool Context Optimizer** - LLM-powered tool definition compression to reduce context token usage
  - Per-server opt-in: audit tool sizes, run LLM optimization, toggle serving optimized tools
  - Deterministic JSON Schema pruning plus LLM-based description compression via Anthropic API
  - Hash-based invalidation detects upstream tool changes, marks optimizations stale
  - Optimizer middleware intercepts tools/list responses when enabled
  - Before/after tool details table with per-tool savings and red/green coloring
  - Concurrent run guard, adaptive batch sizing for large schemas
  - Config: `ARC_RELAY_LLM_API_KEY`, `ARC_RELAY_LLM_MODEL` env vars
  - Migration 014: `tool_optimizations` table, `servers.optimize_enabled` column
- `scripts/lint.sh` - local lint script mirroring CI checks

## [1.0.0] - 2026-04-01

### Changed
- **Renamed from MCP Wrangler to Arc Relay** - new module path `github.com/comma-compliance/arc-relay`
- Binary names: `arc-relay` (server), `arc-sync` (CLI, formerly `mcp-sync`)
- Environment variables: `ARC_RELAY_*` (server), `ARC_SYNC_*` (CLI)
- Config directory: `~/.config/arc-sync/` (CLI)
- Docker image: `ghcr.io/comma-compliance/arc-relay`
- License changed from AGPL-3.0 to MIT

### Added
- **NaCl Box encryption** for archive webhook payloads (X25519 + XSalsa20-Poly1305)
- OSS documentation: AGENTS.md, CODE_OF_CONDUCT.md, SECURITY.md, GitHub issue/PR templates

## [0.3.0] - 2026-03-08

### Added
- **Proxy Middleware Pipeline** - bidirectional request/response processing for MCP traffic
- **Sanitizer middleware** — PII/secret redaction with configurable regex patterns (redact or block)
- **Content Sizer middleware** — response size limits with truncate/block/warn actions (default 500KB)
- **Alerter middleware** — pattern monitoring with log and webhook alert actions
- Middleware toggle UI on server detail page (per-server enable/disable)
- Middleware event log with event type badges (redacted, blocked, truncated, alert)
- `middleware_configs` and `middleware_events` database tables (migration 004)
- 10 unit tests covering all middleware and pipeline behavior

## [0.2.3] - 2026-03-08

### Fixed
- Docker API compatibility: probe daemon version via `/_ping` and pin client API version to match, bypassing the SDK's minimum version check (fixes Docker on Unraid 6.x / Docker 24.x with API 1.43)

## [0.2.2] - 2026-03-08

### Added
- OAuth auto-discovery + dynamic client registration for manual server entry (not just catalog)
- Client-side OAuth discovery triggers when switching auth type dropdown to "oauth"

### Changed
- Improved error message when OAuth auto-discovery fails

## [0.2.1] - 2026-03-03

### Fixed
- Docker startup no longer requires config.toml (env vars are sufficient)

## [0.2.0] - 2026-03-03

### Fixed
- Server edit now preserves status, timestamps, and OAuth tokens on update

## [0.1.1] - 2026-03-01

### Added
- Foundation: proxy, Docker lifecycle, web UI, API keys, health monitor

## [0.1.0] - 2026-02-28

### Added
- Initial open-source release with security hardening
