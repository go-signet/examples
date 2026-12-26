# Signet Examples

[![CodeQL](https://github.com/go-signet/examples/actions/workflows/codeql.yml/badge.svg)](https://github.com/go-signet/examples/actions/workflows/codeql.yml)
[![Trivy Security Scan](https://github.com/go-signet/examples/actions/workflows/security.yml/badge.svg)](https://github.com/go-signet/examples/actions/workflows/security.yml)
[![GitHub release](https://img.shields.io/github/v/release/go-signet/examples?include_prereleases)](https://github.com/go-signet/examples/releases)

Multi-language usage examples for Signet authentication (Go, Python, TypeScript, Bash).

## Quick Reference

| Example                         | Use Case                 | OAuth Flow                   | Language   | Prerequisites    |
| ------------------------------- | ------------------------ | ---------------------------- | ---------- | ---------------- |
| [go-cli](go-cli/)               | CLI login                | Auth Code+PKCE / Device Code | Go         | Go 1.26.12+         |
| [go-tui](go-tui/)               | CLI login (full TUI)     | Auth Code+PKCE / Device Code | Go         | Go 1.26.12+         |
| [python-cli](python-cli/)       | CLI login                | Auth Code+PKCE / Device Code | Python     | Python 3.10+, uv |
| [bash-cli](bash-cli/)           | CLI login (headless)     | Device Code (RFC 8628)       | Bash       | curl, jq         |
| [go-m2m](go-m2m/)               | Service-to-service       | Client Credentials           | Go         | Go 1.26.12+         |
| [python-m2m](python-m2m/)       | Service-to-service       | Client Credentials           | Python     | Python 3.10+, uv |
| [go-webservice](go-webservice/) | API protection           | Bearer validation            | Go         | Go 1.26.12+         |
| [go-bearerauth](go-bearerauth/) | API protection (mixed)   | JWT + Personal API Key       | Go         | Go 1.26.12+         |
| [go-jwks](go-jwks/)             | API protection (offline) | JWKS public-key validation   | Go         | Go 1.26.12+         |
| [go-jwks-multi](go-jwks-multi/) | API protection (N iss)   | JWKS validation (multi)      | Go         | Go 1.26.12+         |
| [go-oidc](go-oidc/)             | Web login (no SDK)       | Auth Code (coreos/go-oidc)   | Go         | Go 1.26.12+         |
| [go-obo](go-obo/)               | Web/CLI → API A → API B  | PKCE + On-behalf-of          | Go         | Go 1.26.12+, Signet OBO |
| [vue-spa](vue-spa/)             | Web login (SPA)          | Auth Code + PKCE (browser)   | TypeScript | Bun 1.2+         |
| [kong-mcp](kong-mcp/)           | MCP gateway (Kong)       | PKCE entry + JWKS validation | Go         | Go 1.26.12+, Kong   |

## Environment Setup

The [go-obo](go-obo/) example uses `SIGNET_URL` plus separate Web, CLI, API A and
API B client settings instead of a shared `CLIENT_ID`; start with its
[environment template](go-obo/.env.example) and [setup guide](go-obo/README.md).

All examples except [kong-mcp](kong-mcp/) and [go-obo](go-obo/) require `SIGNET_URL` and `CLIENT_ID` ([vue-spa](vue-spa/) uses the `VITE_`-prefixed equivalents — see its README). M2M examples additionally require `CLIENT_SECRET`. The [go-bearerauth](go-bearerauth/) server also requires `EXPECTED_AUDIENCE` unless its explicit audience opt-out is enabled, and its client requires `BEARER_TOKEN`. The kong-mcp gateway reads no environment variables — configure it via the plugin block in [`kong-mcp/kong.yml`](kong-mcp/kong.yml) (`issuer`, `gateway_origin`, `jwks_uri`, ...).

Set via environment variables:

```bash
export SIGNET_URL=https://auth.example.com
export CLIENT_ID=your-client-id
export CLIENT_SECRET=your-client-secret  # M2M only
```

Or use a `.env` file in the example directory:

```bash
SIGNET_URL=https://auth.example.com
CLIENT_ID=your-client-id
CLIENT_SECRET=your-client-secret  # M2M only
```

All env-configured examples automatically load `.env` if present (kong-mcp does not read `.env`). Environment variables take precedence over `.env` values.

## Interactive CLI Authentication

These examples authenticate a human user via browser or device code. Auto-detects browser availability: uses Auth Code + PKCE on local machines, falls back to Device Code in SSH/headless sessions. Tokens are cached for reuse.

### Go CLI

Uses the Signet Go SDK. Tokens are stored in the OS keyring.

```bash
cd go-cli
go run main.go
```

### Go TUI CLI

The production-grade counterpart to [go-cli](go-cli/): the same Auth Code + PKCE / Device Code auto-selection, plus an interactive TUI with progress indicators and timers, `token` subcommands (`get` / `inspect` / `decode` / `delete`), caller-supplied extra JWT claims, and an encrypted token cache (AES-256-GCM file with the master key in the OS keyring, file-lock protected). Start with [go-cli](go-cli/) to learn the flow; use [go-tui](go-tui/) as the blueprint when embedding full OAuth authentication into a real CLI tool.

```bash
cd go-tui
go run .
```

### Python CLI

Uses the Signet Python SDK. Tokens are stored in the OS keyring when available, with a fallback cache file at `~/.signet-tokens.json`.

```bash
cd python-cli
uv run python main.py
```

### Bash CLI

Pure shell implementation using only `curl` and `jq` — no SDK or runtime required. Uses the Device Authorization Grant (RFC 8628) exclusively. Tokens are cached to `~/.signet-tokens.json`.

Features: OIDC discovery, token caching/refresh, expiry handling, cross-platform support (GNU/BSD), and security hardening (symlink protection, stdin-based secret passing to avoid process-list leaks).

```bash
cd bash-cli
bash main.sh
```

## Machine-to-Machine (M2M) Authentication

These examples use the Client Credentials grant for service-to-service authentication. No user interaction needed — requires `CLIENT_SECRET`.

### Go M2M

Uses the Signet Go SDK with auto-caching and a pre-authenticated HTTP client.

```bash
cd go-m2m
go run main.go
```

### Resource indicators (sdk-go v1.2.0)

[Go CLI](go-cli/README.md#request-a-token-for-an-api-resources) and
[Go M2M](go-m2m/README.md#request-a-token-for-an-api-resources) accept optional
space-separated `RESOURCES` and demonstrate `WithResources(...)`. The resource
identifies the intended API/audience; scopes identify requested permissions.
Configure Signet's client resource allowlist, and have the receiving API enforce
the matching `EXPECTED_AUDIENCE` (see `go-jwks`).

For M2M, set `RESOURCES=https://api.example.com` and
`API_URL=http://localhost:8088/api/data` to request a targeted token and call the
local JWKS-protected API. The linked walkthrough includes success and rejection
cases. Leaving both variables unset preserves the original userinfo example.

### Python M2M

Uses the Signet Python SDK with auto-refreshing `BearerAuth` for httpx.

```bash
cd python-m2m
uv run python main.py
```

## Web Service — API Token Validation

Protects HTTP endpoints with Bearer token middleware and scope-based access control. Works with any Go HTTP framework.

```bash
cd go-webservice
go run main.go

# Test
curl -H "Authorization: Bearer <token>" http://localhost:8080/api/profile
curl -H "Authorization: Bearer <token>" http://localhost:8080/api/data
```

## Mixed JWT + Personal API Key Validation

Uses
[`sdk-go/bearerauth`](https://github.com/go-signet/sdk-go/tree/v1.2.0/bearerauth)
v1.2.0 to protect one route that accepts either a JWT access token or a
complete Signet Personal API Key (`sgk_…`). JWTs are verified locally after
OIDC discovery and lazy JWKS loading; Personal API Keys receive an online
tokeninfo or introspection verdict on every request. Both credential kinds
produce one normalized identity and pass the same issuer, Client App, and scope
policy.

```bash
cd go-bearerauth
cp .env.example .env
chmod 600 .env
# Configure SIGNET_URL, CLIENT_ID, EXPECTED_AUDIENCE and optional scopes.
go run ./server

# In another terminal, set BEARER_TOKEN in .env to a JWT or full sgk_ key:
go run ./client
```

Choose the resource-server example by credential and integration needs:

| Example | Accepted credentials | Per-request Signet call | HTTP integration |
| --- | --- | --- | --- |
| [go-webservice](go-webservice/) | Tokens accepted by tokeninfo | Tokeninfo for every credential | Legacy SDK `net/http` middleware writes responses |
| [go-jwks](go-jwks/) | JWT access tokens only | Lazy first-use/unknown-key JWKS fetch; otherwise none | JWT-only `net/http` middleware |
| [go-bearerauth](go-bearerauth/) | JWT access tokens and `sgk_…` Personal API Keys | JWT: lazy JWKS fetch, then normally none; key: online every request, with retries possible | Framework-neutral verifier with an explicit adapter |

Use `go-bearerauth` when one route must support both modern OAuth clients and
scripts/CI holding Personal API Keys, or when the application needs to own its
HTTP error mapping and request context.

## Offline JWKS Validation (no SDK, no introspection)

Alternative resource-server pattern: validates JWT access tokens locally using the provider's public keys (`jwks_uri`), with no per-request callback to Signet. Ideal for latency-sensitive or multi-region deployments. Trade-off vs. [go-webservice](go-webservice/): revoked tokens stay valid until their `exp`, so keep access-token TTLs short.

```bash
cd go-jwks
go run main.go
```

## Multi-Issuer Offline JWKS Validation

Same offline JWKS pattern as [go-jwks](go-jwks/), but the resource server accepts tokens signed by **any of N trusted Signets**. Per-token routing by `iss` claim, one cached JWKS per issuer. Use for multi-region deployments, multi-tenant SaaS where each tenant has its own Signet, Signet-to-Signet migrations (both trusted during cutover), or B2B federation.

```bash
cd go-jwks-multi
go run main.go
```

## OIDC Web Login (no SDK)

Browser-based Authorization Code flow against any OpenID Connect provider using the standard [`github.com/coreos/go-oidc/v3`](https://github.com/coreos/go-oidc) library and `golang.org/x/oauth2`. Demonstrates discovery, state + nonce CSRF protection, ID token verification, and the UserInfo endpoint — handy when integrating Signet into an existing Go web app without the SDK.

```bash
cd go-oidc
go run main.go
# then open http://localhost:8080/
```

## On-behalf-of — Go Web, CLI and delegated APIs

[go-obo](go-obo/) demonstrates user delegation across a complete Go Web/CLI →
API A → API B flow using sdk-go v1.2.0. Signet's combined consent grants frontend
access to A and delegated access to B in one screen. A exchanges the user's
source token; B validates the signed user/actor/audience/scope and performs
uncached online introspection before returning that user's fictional orders.

```bash
cd go-obo
cp .env.example .env  # Follow the README to configure Signet and client IDs.
# Run in separate terminals from go-obo/:
go run ./cmd/api-b
go run ./cmd/api-a
go run ./cmd/web      # Open http://127.0.0.1:8090/
go run ./cmd/cli      # Optional browser PKCE client using the same APIs
```

Includes [English](go-obo/README.md) and [繁體中文](go-obo/README.zh-TW.md) guides,
policy/bundle setup, negative tests and revocation verification instructions.
Requires Signet with OBO and combined consent. No frontend
JavaScript toolchain is needed.

## SPA Web Login (Vue 3, browser-only)

The public-client counterpart to [go-oidc](go-oidc/): a **Vue 3 + Vite +
TypeScript** single-page app that runs Authorization Code + **PKCE** entirely
in the browser with [`oidc-client-ts`](https://github.com/authts/oidc-client-ts)
— no backend, no client secret. Demonstrates SSO sign-in, refresh token
rotation, calling the [go-webservice](go-webservice/) API with a Bearer token
(via the Vite dev proxy), and sign-out via token revocation. Requires Signet
to run with `CORS_ENABLED=true` and a registered **public** client — setup
steps and the sessionStorage/XSS trade-off are covered in its README. Uses
[Bun](https://bun.sh) for package management and scripts.

```bash
cd vue-spa
cp .env.example .env   # set VITE_SIGNET_URL and VITE_CLIENT_ID
bun install
bun run dev
# then open http://localhost:5173/
```

## MCP OAuth Gateway (Kong)

A Kong [go-pdk](https://github.com/Kong/go-pdk) plugin that puts one OAuth front
door in front of every MCP server. Internal MCP services stop accepting
hand-written PATs and instead require an Signet-issued access token. Kong does
not run the OAuth flow — it only advertises the entry point (`401` +
`WWW-Authenticate` → RFC 9728 Protected Resource Metadata) and validates the
returned token offline with **RS256 + JWKS** (alg-confusion blocked), then
forwards it to the MCP backend. The MCP client runs Auth Code + PKCE against
Signet itself. One plugin config covers all MCP servers.

```bash
cd kong-mcp
go mod tidy && go build -o mcp-signet .   # build the plugin
docker compose up --build                   # demo stack: Kong + stub MCP upstreams
```

## OAuth 2.0 Flows

- **Authorization Code + PKCE** — Browser-based login, most secure for CLI tools on machines with a browser. The client opens a browser, the user authenticates, and a code is exchanged for tokens.
- **Device Code ([RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628))** — For headless/SSH environments. The user authenticates on a separate device by visiting a URL and entering a code.
- **Client Credentials** — Service-to-service auth with a shared secret. No user involved.
- **Bearer Token Validation** — Server-side verification of credentials sent in the `Authorization` header: online tokeninfo/introspection, offline JWT/JWKS, or the mixed `bearerauth` model.

- **On-behalf-of (OBO)** — A confidential API exchanges a user access token for a short-lived token addressed to a downstream API, preserving the user and recording the acting client. Requires a delegation policy and both user consents; see [go-obo](go-obo/).

## Troubleshooting

- **"Cannot connect to SIGNET_URL"** — Verify the URL is correct and the Signet server is running.
- **"Device code expired"** — Restart the flow; the default timeout is 300 seconds.
- **Token cache location** — `~/.signet-tokens.json` is shared by bash-cli and Python examples. Go CLI examples use the OS keyring, except [go-tui](go-tui/), which caches tokens to an encrypted file (`.signet-tokens.json.enc`, master key in the OS keyring), falling back to a plaintext file if the keyring is unavailable (configurable via `TOKEN_STORE`).
- **OS keyring unavailable** — Go and Python CLI examples fall back to file-based cache automatically.
