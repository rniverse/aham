# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Commands

```bash
bun install
bun run dev                   # watch mode
bun run start                 # production

bun run lint                  # biome check --write

bun run generate-keys         # print JWT_PRIVATE_KEY / JWT_PUBLIC_KEY to paste into .env

bun run db:main generate      # (re)generate migrations from schema.ts
bun run db:main migrate       # apply pending migrations
bun run dbsync:main           # full resync: drop migrations dir, introspect, generate, migrate

bun run test                  # run all tests (pretest fires automatically)
bun run test:watch
NODE_ENV=test bun test tests/api/auth.public.test.ts   # single file
```

`pretest` regenerates migrations and resets the `aham_test` database to a clean state — always use `bun run test`, not bare `bun test`.

`.env.test` (git-ignored) must exist alongside `.env` and must set `DATABASE_URL` to the `aham_test` database and `LOG_LEVEL=silent`.

## Architecture

**aham** is a central authentication service. It issues RS256-signed JWTs and publishes a JWKS endpoint (`GET /.well-known/jwks.json`) so any downstream service can verify tokens locally without calling back here.

### Layer structure

```
src/
  index.ts                  — init() + boot via @rniverse/shared/elysia (createApp owns onError, request logging, graceful shutdown)
  config.ts                 — the ONLY file that reads process.env; all values via getters
  connections/              — createRegistry (postgres + named `notify` http client); pg(), http(), health
  db/schema.ts              — Drizzle table definitions only; no db() singleton
  enums/                    — errors (key → status code + numeric code) via createErrorEnum
  middlewares/              — auth guard (soft / base / strict) built on @rniverse/shared/auth
  api/
    index.ts                — mounts cors, public, and protected routers under /api
    public/*.api.ts         — unauthenticated routes
    protected/*.api.ts      — routes behind guard.base (or guard.strict per route)
  services/                 — business logic; no direct env access, no http response shape
  services/oauth/           — base.service.ts builder + one file per provider
  utils/                    — stateless helpers: token.util.ts (sign/jwks/random/digest), request meta (ipOf/userAgentOf/metaOf); password hashing and duration parsing come from @rniverse/utils
  schema/fields.ts          — shared valibot field pipes (email, password, username, name)
  schema/api/*.schema.ts    — valibot request schemas per domain
  scripts/                  — generate-keys.ts, setup-test-db.ts (committed; migrations they produce are git-ignored)
```

### Naming conventions

- Exported service objects: `service$domain` (e.g. `service$auth`, `service$session`)
- Exported util objects: `utils$domain` (e.g. `utils$token`)
- File-private names: `__name` prefix
- `pg()` is the Drizzle query client accessor (not `getDb()`, not `postgres()`)
- Route naming: `domain/entity/verb` — e.g. `auth/invite/revoke`, never `login`/`register`
- camelCase for TS identifiers, snake_case for DB columns and JSON payload keys

### Request/response envelope

Every response is `{ ok: true, data: ... }` or `{ ok: false, error: { code, message } }`. Route handlers call `ok(data)` from `@utils` for success. Errors always go through `AppError(enum$error.key.SOME_KEY)` — never construct the error shape in a route handler. The global `onError` (installed by `createApp` from `@rniverse/shared/elysia`, fed `BOOTSTRAP_ERRORS`) also catches Elysia's own VALIDATION and NOT_FOUND errors and normalizes them into the same envelope.

Error numeric codes are auto-generated sequentially by `sync$seq` at module load — never hardcoded.

### Auth guards

Three Elysia plugins in `middlewares/auth.middleware.ts`, built by `middleware.auth()` over a `createAuth()` verifier from `@rniverse/shared/auth` (aham's own public key; `check` = blocklist lookup):

- `guard.soft` — no token or invalid token both resolve to `user: undefined`; never throws. Used by `auth/invite` (behaves differently when signed in but doesn't require it).
- `guard.base` — requires valid token; non-strict (no blocklist check). Mounted once at the protected router root.
- `guard.strict` — reuses `base`'s already-verified `user` and adds a blocklist check. Applied to the irreversible routes: `auth/password/change`, `auth/invite/revoke`, `user/change/username`.

### Token mechanics

- **Access token:** RS256, `ACCESS_TOKEN_TTL` (15 min), claims `{ sub, fid }`. Never individually revocable — stateless by design; strict routes refuse it once its family is blocklisted (reuse kill, logout, password reset).
- **Refresh token:** raw random value (SHA-256 hashed before storage, never stored raw). Rotation on every `session/refresh` call; claim + issue + `replaced_by` run in one transaction. Reuse of an already-rotated token revokes the entire family and adds `blocklist:fid:{family_id}` to the cache for `FAMILY_BLOCKLIST_TTL` (1 d) — unless it was rotated less than 30 s ago *and* is presented from the same IP + User-Agent as the request that rotated it (a concurrent refresh from another tab), which only gets a 401.
- **Verification:** signature + expiry + issuer for every guard; `guard.strict` additionally runs the verifier's `check` (blocklisted family or user). A bad token always maps to the same `INVALID_TOKEN` error regardless of which check failed.
- JWT keys are provided as base64-encoded PEM via `JWT_PRIVATE_KEY` / `JWT_PUBLIC_KEY` env vars. Use `bun run generate-keys` to generate them.

### OAuth flow

`oauth$base.create(config)` in `services/oauth/base.service.ts` is the composable builder for OpenID Connect providers: provider files supply URLs, JWKS, issuers, credentials and a `mapper.profile(claims)`. Both legs use PKCE S256. The client sends `code_challenge` to `/start` and `code_verifier` to `/exchange`; there are no cookies. CSRF state is cached (`OAUTH_STATE_TTL`, single-use) with aham's own provider verifier and nonce. Identity comes only from the verified ID token (RS256, issuer, audience, expiry, nonce). Its `sub` decides who signs in (linked account first; email only for a first-time identity, verified, NFC + lowercased, create + link in one transaction). Tokens never appear in the redirect URL and are never stored: `callback()` stores only `{ userId, challenge, at }` behind a single-use code (`OAUTH_CODE_TTL`). `exchange` checks the verifier (a wrong one does not burn the code), refuses a ticket older than a password reset, then claims the code, issues the session and writes a used marker in one transaction. A replay with the right verifier revokes that session family.

### Cache / blocklist

`service$cache` is a Postgres-backed key/value store (`cache_entries` table) intended to be swappable for Redis later — only `cache.service.ts` would change. `service$blocklist` is a thin wrapper over `service$cache` that manages key shapes; callers never format keys directly. Every `acquire` sweeps up to 100 expired rows (a failed sweep is logged and skipped).

### Path aliases

TypeScript path aliases (defined in `tsconfig.json`) map `@app`, `@config`, `@connections`, `@connections/*`, `@db/*`, `@enums/*`, `@middlewares/*`, `@services`, `@services/*`, `@utils`, `@utils/*`, `@api`, `@api/*`, `@schema/*`, `@tests/*` to their `src/` counterparts. Bun resolves these natively — no build step.

### Tests

Integration tests in `tests/api/*.test.ts` + `tests/app.test.ts`. Routes are exercised via `app.handle(new Request(...))` — no real socket. `src/index.ts` exports `init()` and guards server startup with `import.meta.main` so tests can import without binding a port. `tests/setup.ts` (preloaded via `bunfig.toml`) opens DB connections once and truncates all tables before each test. `tests/utils.ts` provides `call()`, `signup()`, `oauthFlow()`, token spies, and direct-DB helpers for aging rows.

### Deferred / not yet built

Redis, rate limiting on public endpoints, bulk invite, OAuth providers beyond Google, a background worker for cache/invite housekeeping.

## Review rule

Every change in this repo gets a pessimistic review from the `devil` subagent (`.claude/agents/devil.md`) before it is committed and again before a pull request is opened or updated. Fix its Critical and High findings, or say in the pull request why not, and list the rest in the pull request description.
