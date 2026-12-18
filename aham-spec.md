# aham — Specification

This document reflects decisions made during design discussion, not a
read-back of the implementation. Where the implementation is known to
diverge from a decision below, it's called out explicitly in
**Discrepancies found**, at the end, rather than silently matched.

## 1. Purpose

A central authentication service that other projects — of any language or
stack — consume purely as an HTTP API. It owns identity: invite-based signup,
signin, password lifecycle, OAuth, and session/token management. It does not
own authorization/permissions for other services.

## 2. Tech stack

- **Runtime:** Bun for local dev. Deploy target was left open, so code
  avoids depending on Bun-only APIs where a reasonable alternative exists
  (e.g. `crypto.getRandomValues` over `Bun.password`, `jose` over a
  Bun-specific JWT lib). OAuth/argon2/jose were chosen partly because they're
  known to work on Cloudflare Workers, based on the person's past experience
  hitting Bun-incompatibility there on a different project.
- **Framework:** Elysia
- **Database:** PostgreSQL, via Drizzle ORM + postgres-js, accessed through
  `@rniverse/connectors/postgres`' `PostgresConnector` (`drizzle-orm/
  postgres-js` + the `postgres` npm package). Its `appName` (Postgres
  `application_name`) comes from the required `INSTANCE_NAME` env var via
  `config.appName` — the connector has no default.
- **Shared libs:** `@rniverse/utils` (private) for `log`, `ulid`/`uuid`,
  `sync$seq`, `boundedParseInt`/`safeParseInt`, its `_` re-export (es-toolkit,
  lodash-compatible — used for `_.omit` in `sanitize`), its `date` re-export
  (dayjs with the `duration` plugin extended), its `jose` re-export, and its
  `argon2` re-export (named `password`). `@rniverse/connectors` (private) for
  the Postgres connection lifecycle.
- **Validation:** valibot (standardized on, replacing Elysia's default
  TypeBox) — chosen because Elysia 1.4+ supports Standard Schema, valibot
  implements it, and valibot's `pipe`/transform actions (e.g. `toLowerCase()`)
  are far less verbose than TypeBox's `Decode`/`Encode` pair. Plain ajv was
  considered and rejected: Elysia has no path to use ajv as its validator —
  not natively, and not via Standard Schema, since ajv itself hasn't
  implemented that interface.
- **JWT:** `jose`, used via `@rniverse/utils`'s re-export rather than a
  second direct import, specifically because `@rniverse/utils`'s own
  `jwt$.sign`/`jwt$.verify` helpers are hardcoded to HS256 with a shared
  secret — incompatible with the RS256 + JWKS design below — but the
  underlying `jose` library it re-exports is still usable directly.
- **Lint/format:** Biome, config copied verbatim from the sibling
  `ledger-server` project (tabs, single quotes, 80-col, `preset: "recommended"`,
  `noExplicitAny: off`, `noNonNullAssertion: off`, `organizeImports: on`).
- **Email: none.** `aham` has no email provider of its own — **revised from
  an earlier version of this section**, which had it calling Resend
  directly. It now calls `POST /api/notification/send/sync` on the `notify`
  service instead (`service$notify.send()` in `notify.service.ts`), which
  is the one thing that still talks to Resend (see `notify`'s spec §1,
  §2). See §12 for the config that replaced `RESEND_API_KEY`/
  `RESEND_FROM_EMAIL`.
- **Shared libs (cross-service), `@rniverse/shared`:** a fifth workspace
  package, extracted mid-build once `aham` and `notify` were found
  hand-rolling the same thing verbatim — see the workspace root's
  `/Users/sage/git/rniverse/CLAUDE.md` (`## shared` section) for the full
  rationale. `aham` uses:
  - `createRegistry` — connection lifecycle (postgres) and the named HTTP
    client to `notify` (`http().get('notify')`), declared as config and
    connected by one `init()` call. Not used: the Kafka piece — `aham`
    doesn't talk to Kafka.
  - `createApp` / `listen` / `boot` / `registerShutdown` — the Elysia app
    shell and graceful shutdown, including the exact
    `if (import.meta.main) { ... }` boot sequence, which was
    byte-identical between `aham` and `notify` before the extraction.
  - `createErrorEnum` — the `[key, message, status]` list → `AppError`
    class + sequential-code generator pattern (§10's error registry is
    still `aham`'s own list; only the mechanism that builds `AppError` from
    it moved).
  - The request-logging middleware (path-only, no querystring — the OAuth
    callback route carries `code`/`state` as query params, and those must
    never land in logs).
  `connections()`, `http()` are getters, not plain properties, matching the
  `pg()` convention already used for shared instances.

## 3. Core architecture decision: RS256 + JWKS

Access tokens are signed with a private key only this service holds, and
verified anywhere else using the matching public key, published at
`GET /.well-known/jwks.json`. This means any consuming service — in any
language — verifies a token's signature and expiry **locally**, without a
network call back to this service and without sharing a secret. This is the
single decision most other choices in this spec follow from.

`JWT_KEY_ID` (env var) tags the signing key in both the JWT header (`kid`)
and the published JWKS entry. This exists so a future key rotation can
publish the old and new public keys side by side under different `kid`s —
tokens signed under the old key keep verifying until they naturally expire,
while new tokens use the new key. Without this, rotating keys would break
every live token instantly.

Keys are provided via env vars as base64-encoded PEM
(`JWT_PRIVATE_KEY`, `JWT_PUBLIC_KEY`), not file paths — chosen once it
became clear the deploy target might be a filesystem-less environment like
Cloudflare Workers. Base64 (not escaped-newline PEM) was chosen so the value
survives being pasted into any secrets manager UI without an escaping rule
to get wrong.

## 4. Naming conventions

### Routing
`domain/entity/verb`, fully nested by sub-entity, verb last:
`auth/signin`, `auth/invite`, `auth/invite/revoke`, `auth/signup`
(explicitly **not** `login`/`register`), `auth/password/forgot`,
`auth/password/reset`, `auth/password/change`, `oauth/:provider/start`,
`oauth/:provider/callback`, `oauth/exchange`, `user/me`,
`user/change/username`, `session/refresh`, `session/revoke`.

**Exceptions to verb-last:** OAuth routes sit under their own top-level
`oauth/` domain, not `auth/oauth/`. `user/change/username` puts the verb
before the field, mirroring the `user.change.username()` method grouping
below.

**Exception:** `/.well-known/jwks.json` stays at that exact literal path,
at the domain root, not under `/api` and not renamed to fit the convention
— it's a fixed spec path (RFC 8615) that other services and OIDC tooling
expect verbatim.

### Methods
Dot-composed, mirroring the route nesting, camelCase-free —
`auth.signin()`, `auth.invite()`, `auth.invite.revoke()`, `auth.signup()`,
`auth.password.forgot()`, `auth.password.reset()`, `auth.password.change()`,
`auth.oauth.start()`, `auth.oauth.callback()`, `auth.oauth.exchange()`,
`user.me()`, `session.refresh()`.

**Exception — grouped by verb, not by route, once a domain has 2+ sibling
operations under the same verb:** `user.change.username()` /
`user.change.password()` (route is `user/change/username`, method nesting
is `change.{username,password}` so both changeable fields sit together);
`session.revoke.token()` / `session.revoke.family()` / `session.revoke.user()`
(one route, `session/revoke`, but three distinct revocation scopes as
sibling methods rather than three positional-argument variants of one
function).

### Files — layered, not nested by route
Split by architectural layer (api / service / util), not by the route tree:

```
api/public/*.api.ts        — one file per top-level domain (auth, oauth, session)
api/protected/*.api.ts     — same domains, only the routes that need a session
api/index.ts               — consolidator: cors, mounts public + protected
services/*.service.ts      — auth, invite, user, session, cache, blocklist, notify
services/oauth/base.service.ts       — composable builder
services/oauth/<provider>.service.ts — config + profile mapping only
utils/token.util.ts         — sign, jwks, random, digest (stateless, no DB, no AppError); password hashing and duration parsing come from `@rniverse/utils`
utils/index.ts               — request/response helpers: ipOf/userAgentOf/metaOf; re-exports sanitize, ok(), mask from `@rniverse/utils`
db/schema.ts                 — table defs only; no db/index.ts, no db() accessor
connections/postgres.connection.ts — the one external connector aham owns directly
connections/index.ts           — lifecycle (init/close/health/status) + pg()/http() (`http().get('notify')` is the named client to the `notify` service, see §2)
enums/*.enum.ts + index.ts       — errors
schema/fields.ts               — shared valibot field pipes (email, password, username, name)
schema/api/*.schema.ts + index.ts — valibot request schemas (auth, oauth, session, user)
middlewares/auth.middleware.ts     — auth guard (soft / base / strict) via `@rniverse/shared/auth` + `middleware.auth()`; request-logging is now `@rniverse/shared`'s, see §2
scripts/generate-keys.ts             — committed source; prints keys, writes nothing
scripts/setup-test-db.ts             — committed source; resets the `aham_test` database (§14)
```

`pg()` (not `postgres()`) was the deliberate choice for the query-instance
accessor — matches the informal shorthand already used for the tool
(`pg` package, `psql`), not just brevity for its own sake. `redis()` would
follow the same pattern when added later.

### Export namespacing
`service$domain` and `utils$domain` — the `$` marks "this is the domain's
public surface," extended from the `@rniverse/utils` convention
(`cxt$req`, `sync$seq`) to our own services *and* to local utils, one step
further than the `ledger-server` reference project, which only used `$` on
services (its own `slug.util.ts` exported a bare `slug`, no `$`).
`__`-prefixed names denote a private implementation detail inside a file,
not part of its exported surface (carried over from `ledger-server`'s
`__list` convention, for use if/when a file needs one).

### Variable naming
- Abbreviations are fine regardless of length: `doc`, `req`, `config`,
  `cfg`, `id`.
- A single word is the default and preferred form: `session`, `user`,
  `hash`, `payload`, `refreshToken`.
- A short qualifying suffix reading as a type-tag is fine: `reqId`,
  `userId`.
- A 3-part modifier+domain+shape compound is fine when it's precise:
  `cachedUserRecord`.
- Vague 2-word noun-noun blends are the actual thing to avoid — not word
  count: `cachedDoc` (cached *as what shape*?) and `sessionUser`
  (ambiguous head noun) both fail; `cachedUserRecord` and `session` both
  pass.
- Default to the plain noun; only qualify when the qualifier does real
  disambiguating work in that scope. Concretely decided:
  `hash` (not `hashedPassword`), `user` (not `userRecord`), `payload` (not
  `tokenPayload`), `refreshToken` (not `refreshTokenRecord`), `user` (not
  `existingUser`).
- `_x` prefix means "the next/updated version of a value already named `x`
  in this scope" (e.g. `_user` after `service$user.update(...)`) — it is
  **not** a general-purpose descriptive prefix, so two genuinely distinct
  inputs to the same function get two distinct real names instead
  (`currentPassword` / `nextPassword`, not `password` / `_password`).
- camelCase for locals, preferring short or single-word names; snake_case
  is reserved for Postgres columns and JSON payload keys, never TS
  identifiers.
- No compressed one-liner `.filter()/.reduce()` chains; multi-step logic
  gets named intermediate variables even at the cost of extra lines —
  readability over compression.
- `URL` vs `URI` casing is **not** a single blanket rule: use `URI`
  (`redirectURI`) when naming the literal OAuth-spec term, use `URL` for
  the service's own general-purpose address fields — *unless* the parent
  object already disambiguates, in which case the suffix is dropped rather
  than repeated: `config.url.auth` / `config.url.client`, not
  `config.url.authURL`. `config.google.redirectURI` keeps its suffix since
  it isn't nested under a `url` group. In snake_case (DB/JSON), both go
  fully lowercase (`avatar_url`; `redirect_uri` if the OAuth term were ever
  persisted). This is deliberately asymmetric with `Id`, which stays
  lowercase-`d` (`userId`, `reqId`) rather than becoming `ID` — there is no
  single "acronyms are always capitalized" rule in play here.

## 5. Database schema

| Table | Columns | Notes |
|---|---|---|
| `users` | `id` (ULID, PK), `email` (unique, not null), `username` (unique, **nullable**), `name` (nullable), `hash` (nullable — null for OAuth-only accounts), `email_verified_at` (nullable), `created_at`, `updated_at` | Username uniqueness is case-sensitive at the DB layer; case-insensitivity is enforced by lowercasing at the API boundary (valibot transform), not a DB-level expression index — deliberately kept out of the database. `name` is a display name, set at signup-completion or from an OAuth profile; nullable because an OAuth provider may withhold it. |
| `oauth_accounts` | `id` (PK), `user_id` (FK → users, cascade), `provider`, `provider_account_id`, `created_at` | Unique constraint on `(provider, provider_account_id)`. |
| `refresh_tokens` | `id` (PK), `user_id` (FK, cascade), `token_hash` (unique — raw token never stored), `family_id`, `replaced_by` (nullable, self-referential), `user_agent` (nullable), `ip` (nullable), `revoked_at` (nullable), `expires_at`, `created_at` | `user_agent`/`ip` captured on every issuance (signin *and* every rotation), for future fraud-detection use. |
| `verification_tokens` | `id` (PK), `user_id` (FK, cascade), `token_hash` (unique), `type` (`'password_reset'`), `expires_at`, `used_at` (nullable), `created_at` | Single-use: `used_at` set on consumption. The `type` column is kept as a discriminator for future kinds, but email verification moved to `invites` (§7), so `'password_reset'` is the only value written today. |
| `invites` | `id` (ULID, PK), `email` (not null), `token_hash` (unique — raw token never stored), `invited_by` (FK → users, **on delete set null**; null for self-signup), `user_id` (FK → users, **on delete set null**; set to the created user on acceptance), `status` (`'pending' \| 'accepted' \| 'expired' \| 'revoked'`), `expires_at`, `accepted_at` (nullable), `created_at` | Backs invite-based signup (§7). Expiry is enforced lazily on read; a stale `pending` row is flipped to `expired` when a fresh invite is issued for the same email. |
| `cache_entries` | `key` (PK), `value`, `expires_at`, `created_at` | Generic key-value store backing `service$cache`; Postgres-backed for v1, swappable for Redis later without changing callers. |

IDs are ULIDs (`ulid.generate()` from `@rniverse/utils`), not UUIDs, for the
same reason as the `ledger-server` reference project: they sort
chronologically.

## 6. Token & session mechanics

- **Access token:** RS256, 15-minute default TTL (`ACCESS_TOKEN_TTL`),
  claims `sub` (user id) and `fid` (refresh-token family id) — no `email`
  claim. Email was in the original claim set but was dropped once it became
  clear nothing in this codebase ever reads it back off a verified token
  (every route handler that needs the user's identity uses `sub`); kept out
  as an unused surface rather than carried "just in case" for a downstream
  consumer. Never individually revocable — deliberately stateless, since a
  per-token revocation list would defeat the purpose of using JWTs at all
  (it would make every verification stateful again). Ordinary routes cap a
  stolen access token's life at 15 minutes by expiry alone; strict routes
  (below) also refuse a token whose family was blocklisted by a reuse kill,
  a logout (`session/revoke`) or a password reset.
- **Refresh token:** a random, cryptographically secure value
  (`crypto.getRandomValues`, not `Math.random` — `@rniverse/utils`'s own
  `random.ts` was explicitly rejected for this because it's `Math.random`-based
  and unsuitable for anything security-sensitive). Stored **hashed**
  (SHA-256, not argon2 — argon2's deliberate slowness is wrong for a
  high-frequency lookup key; the token already carries enough entropy that
  a fast hash is appropriate). Default TTL 30 days
  (`REFRESH_TOKEN_TTL_DAYS`, parsed via `boundedParseInt` with a 1–90 day
  clamp).
- **Family (`family_id`):** assigned once per token issuance (signin,
  signup-completion), shared by every refresh-rotation descended from that
  login. Represents one continuous session lineage (effectively "one
  device's login").
- **Rotation:** every `session.refresh()` call issues a brand-new
  access+refresh pair under the *same* `family_id`, and marks the
  presented refresh token `revoked_at` + `replaced_by → <new row id>`.
- **Client shape:** `session.issue()` returns `{ id, tokens }` — `id` is the
  refresh-token row PK, used only internally for the `replaced_by` chain.
  Every token-issuing endpoint (`signin`, `signup`, `session/refresh`,
  `oauth/exchange`) returns just `tokens` = `{ accessToken, refreshToken }`;
  the row id is never exposed.
- **Rotation is atomic:** the claim (conditional `UPDATE … SET
  revoked_at`), the new row and the `replaced_by` link happen in one
  transaction, so a concurrent refresh that loses the race sees the
  finished rotation, never a half-done one.
- **Reuse detection:** if a refresh token is presented that's already
  `revoked_at`, that's treated as reuse of an already-rotated token —
  either a client bug or a stolen copy racing the legitimate one. The
  **entire family** is revoked immediately (not "log once, revoke on
  second occurrence" — the immediate option was the explicit choice), and
  `blocklist:fid:{family_id}` is set for 24 hours (chosen as a buffer
  comfortably longer than any already-issued access token's 15-minute
  life). **Grace window:** a token rotated (`replaced_by` set) less than
  30 seconds ago, presented from the same IP and User-Agent as the
  request that rotated it (the replacement row's `ip` / `user_agent`),
  only gets `INVALID_TOKEN` — that is a concurrent refresh (two tabs of
  one browser) losing the race, and killing the family would log out the
  winner too. From any other client it is reuse and kills the family: a
  thief who refreshed first would otherwise keep the session while the
  real client was quietly logged out. A client whose own refresh response
  was dropped still gets a 401 and must sign in again.
- **Logout (`session/revoke`)** revokes the token's family and blocklists
  it for the access-token lifetime (+1 min). **Password reset** revokes
  every refresh token of the user and blocklists every family that minted
  an access token within that lifetime; new sign-ins start new families.
- **Blocklist / kill-switch:** `service$blocklist` is split by subject —
  `family.add`/`family.check` (kill / test one session lineage) and
  `user.add`/`user.check` (every session for a user; `user.add` is the
  kill-switch primitive, no route wired yet — it blocks *every* token of
  the user, new ones included, so reset uses family blocks instead). The `blocklist:` / `fid:` /
  `user:` key shapes stay inside that service; callers never format keys.
  Built on `service$cache` (Postgres-backed today, Redis planned later — the
  swap only touches `cache.service.ts`, nothing above it).
- **Verification:** a `createAuth()` verifier from `@rniverse/shared/auth`,
  configured in `auth.middleware.ts` with aham's own public key (no HTTP
  call to itself), `issuer: config.url.auth`, and a `check` function that
  looks up the blocklist (`fid:` and `user:` keys).
  - Non-strict: signature + expiry + issuer check only. This is what
    ordinary protected routes use.
  - Strict: additionally runs `check`. Reserved for sensitive flows.
  - Strict reuses the payload `guard.base` already verified rather than
    decoding the same JWT twice.
  - Any token failure maps to `AppError('INVALID_TOKEN')` — deliberately
    the *same* error regardless of which specific case triggered it
    (expired signature, revoked-token reuse, blocklist hit), so a client
    (or attacker) can't distinguish "your token expired" from "we detected
    fraud and killed your session" from the response alone.
- **Auth guard (`middlewares/auth.middleware.ts`)** exposes three variants,
  each a named Elysia plugin:
  - `guard.soft` — no `Authorization` header, or an invalid token, both
    resolve to `user: undefined` (never throws). For routes that behave
    differently when signed in but don't require it (`auth/invite`).
  - `guard.base` — requires a valid token (`UNAUTHORIZED` if absent,
    `INVALID_TOKEN` if bad); non-strict. Mounted once at the protected
    router root.
  - `guard.strict` — runs after `base`, adds the blocklist check on the
    already-verified `user`. Applied to the routes that act irreversibly
    for the account: `auth/password/change`, `auth/invite/revoke` and
    `user/change/username`.

## 7. Signup, invite & password lifecycle

### Invite-based signup

There is no password-at-signup. An account is born only when someone
accepts an invite, and accepting the invite link *is* the proof of inbox
control — there is no separate email-verification step or endpoint.

- **`auth/invite` `{ email }`** creates one `invites` row (`status:
  'pending'`), stores only the hash of a random token, and emails the link
  (`CLIENT_URL` with `token` added to its query) via `service$notify`. It
  returns `{ email, expiresAt }`. It never issues session tokens and never
  creates a user.
  - The route uses `guard.soft`: called with a valid session it sets
    `invited_by` to the caller; called anonymously it's self-signup and
    `invited_by` is null.
  - **Single email per request** — no array/bulk form. A caller inviting
    several people sends several requests; a dedicated `auth/invite/bulk`
    is the intended path if one-shot bulk is ever needed (deferred, §13).
  - If a **user** already exists for that email, nothing is created or
    sent, and the response is the usual `{ email, expiresAt }` — the public
    route must not reveal which addresses have accounts.
  - If a **non-expired `pending` invite** already exists for that email,
    nothing new is created or sent and the response is the usual
    `{ email, expiresAt }` (a 409 here told an unknown address, 200 then
    409, from a registered one, 200 then 200). A partial unique index
    (`invites_email_pending_unique`, `email` where `status = 'pending'`)
    enforces one pending invite, so concurrent invites can't both get in;
    the losers get the same 200. `INVITE_ALREADY_PENDING` stays in the
    registry but is no longer returned. If the prior
    invite is expired, it is flipped to `expired` and a fresh row is
    issued (its expiry is never bumped in place).
  - If the email can't be sent (notify down), the new row is deleted (so a
    retry isn't blocked) and the response is still 200, the same as for a
    registered address.
- **`auth/invite/revoke` `{ email }`** — protected (`guard.strict`),
  owner-only. Flips a row to `status: 'revoked'` where `email` matches,
  `invited_by` is the caller, and `status` is `pending`. Anything else
  (no such row, not the owner, already accepted/expired/revoked) →
  `NOT_FOUND` (404), so ownership isn't disclosed.
- **`auth/signup` `{ token, name, username?, password }`** consumes a
  `pending`, non-expired invite (else `INVITE_TOKEN_INVALID`, 401). The
  token is checked before the password is hashed, so a bad token costs no
  argon2 hash:
  - `name` is **required** (≤64; letters of any script with their marks,
    digits, words joined by one space, `.`, `-` or apostrophe; stored NFC);
    `username` is **optional** (settable later, once, via
    `user/change/username`); `password` is required (8–128, NFC — signin
    and `current` are NFC-normalized too, so the same passphrase typed on
    another keyboard still matches).
  - Creates the user with `email` taken from the invite and
    `email_verified_at` set to now (the link proved inbox control).
  - Marks the invite `status: 'accepted'`, sets `accepted_at` and
    `user_id`.
  - **Auto-issues an access + refresh pair** — the person shouldn't have
    to sign in again immediately after completing signup.
- **Invite TTL:** `INVITE_TOKEN_TTL` (env, compact-duration string,
  default `1d`) — see §12.

### Signin & passwords

- **Signin is blocked until email is verified** — throws
  `EMAIL_NOT_VERIFIED` (403, not 401: the credentials were correct, the
  *account* isn't usable yet). In practice the only way to hold an
  unverified account is an OAuth sign-in whose provider did not confirm
  the email.
- **Password reset revokes every session** (`session.revoke.user()`,
  refresh tokens *and* live access tokens on strict routes) —
  security-sensitive: an attacker with a live stolen session shouldn't
  survive the legitimate user "securing" the account. Using one reset link
  retires every other unused one.
- **`password/forgot` answers the same for every address**: 200 for an
  unknown one, and 200 for a real one even if the email can't be sent (the
  unsent token is deleted and the failure logged).
- **Password change revokes nothing** — deliberately asymmetric with
  reset; changing a password you already know shouldn't log out your other
  own devices. The route additionally uses `guard.strict` (§6).
- An OAuth-only user (no `hash`) can use `password.forgot`/`reset` to set
  their *first* password — no separate "add a password" feature needed,
  since reset already proves email ownership via token regardless of
  whether a hash previously existed.

### Username

- `username` is set at most once. It may be omitted at `auth/signup` and
  supplied later through **`user/change/username` `{ username }`**
  (protected, strict). That route only writes when the current value is null;
  once set, it throws `USERNAME_ALREADY_SET` (409). There is no rename
  path.

## 8. OAuth

- **Composable, not class-based:** a `base.service.ts` builder
  (`oauth$base.create(config)`) supplies `start`/`exchange`/`profile`/
  `callback` from a plain config object; a provider file supplies only its
  URLs, client id/secret, scope, and a `mapper.profile()` function.
  Composition was chosen explicitly over class inheritance because nothing
  else in the codebase uses classes.
- **Config shape:** `{ url: { authorize, token, userinfo, redirect },
  client: { id, secret }, scope, pkce, mapper: { profile } }` — nested `url`/
  `client` objects, `mapper.profile()` rather than a bare `mapProfile`
  function, per explicit request.
- **`start()` returns JSON, it doesn't redirect itself.** `GET
  oauth/:provider/start` responds
  `{ ok: true, data: { redirect: <provider-auth-url> } }` (the normal
  envelope, §10) rather than issuing an HTTP 302; the caller (browser or
  app) navigates there itself. This is a change from the original "redirect
  to provider" decision, made so a non-browser caller gets the URL as data
  it can act on instead of a redirect response it has to intercept.
- **Optional post-callback redirect override:** `start` accepts an
  `?redirect=<url>` query param. When present, it's threaded through the
  cached CSRF state and, on a successful `callback()`, used as the base URL
  for the final redirect (`?code=...` appended) instead of the default
  `CLIENT_URL`. Its origin must be in `OAUTH_REDIRECT_ORIGINS` (default:
  `CLIENT_URL`'s origin), else `start` answers 400
  `OAUTH_REDIRECT_NOT_ALLOWED`. The error path (state mismatch, provider
  error, token-exchange failure, etc.) always falls back to
  `CLIENT_URL?error=...`.
- **CSRF protection:** `start()` generates a `state` value; it's cached
  (`oauth:state:{state}` → `{ provider, redirect, verifier }` JSON, 10-minute TTL,
  written via a collision-checked acquire-and-retry loop — see `service$cache.acquire`)
  before the route hands the provider URL back to the caller. `callback()`
  looks the state up via an atomic pop (one delete-and-return call, not a
  get followed by a separate delete), rejects with `OAUTH_STATE_MISMATCH`
  if missing or the provider doesn't match, and — since popping already
  removed it — the same state can never be presented twice.
- **State bound to the browser:** `start` also sets the state as a cookie
  (`aham_oauth_state`, HttpOnly, SameSite=Lax, `Path=/api/oauth`, 10 min,
  Secure when `AUTH_SERVICE_URL` is https); the callback requires the cookie to
  equal `state` and clears it. Without this, an attacker could send a
  victim's browser to a callback URL with the attacker's own state and
  code (login CSRF). The client must therefore call `start` with
  credentials (`fetch(…, { credentials: 'include' })`) from an origin in
  `CORS_ORIGINS`, and aham must be same-site with the client.
- **PKCE (S256):** for providers with `pkce: true` (Google), `start` sends
  a `code_challenge` and the callback sends the matching `code_verifier`,
  kept server-side in the cached state.
- **Provider errors:** a callback with `?error=…` (the user cancelled) or
  without a `code` redirects to `CLIENT_URL?error=OAUTH_PROVIDER_ERROR`
  (after consuming the state), not a 422.
- **Who signs in:** the provider's account id (`sub`) decides first. A
  `(provider, sub)` already in `oauth_accounts` signs in as the user it is
  linked to, whatever email the provider reports now — so a changed
  provider email neither creates an orphan account nor reaches anyone
  else's. Only an identity seen for the first time looks at the email
  (NFC + lowercased), and only if the provider confirms it is verified
  (`profile.emailVerified`, else `OAUTH_EMAIL_UNVERIFIED`): it links to the
  account with that address, or creates one, in one transaction. Two
  concurrent first sign-ins: the loser retries the lookup once and signs
  in as the winner's user.
- **Profile fields:** `mapper.profile()` also yields a display `name`,
  stored on `users.name` when the OAuth path creates the user — if it
  passes the signup `name` rules; otherwise `null`.
- **Pending invites:** when an OAuth callback creates a *new* user, any
  `pending` invite for that email is flipped to `expired` — the account
  now exists, so the outstanding link is dead.
- **Tokens never appear in the callback redirect URL.** A raw access/
  refresh pair in a URL would leak into browser history, server logs, and
  `Referer` headers. Instead, `callback()` stores only the session
  parameters (`{ userId, ip, userAgent, binding, at }` — never a token) behind a
  short-lived (60s), single-use random code (`oauth:exchange:{code}`,
  written via the same collision-checked acquire-and-retry loop as the CSRF
  state) and redirects with only that code; a separate `POST
  oauth/exchange` pops the code (atomic, so it can be redeemed at most
  once) and only then issues the session. An unredeemed code therefore
  holds nothing usable, and expired cache rows are swept (a batch of up to
  100 on every new state or code). This addition wasn't
  explicitly requested — it was made unilaterally as a security correction
  while implementing the callback route, and is called out here for
  visibility.
- **Exchange code bound to the browser:** the callback also sets
  `aham_oauth_exchange` (HttpOnly, SameSite=Lax,
  `Path=/api/oauth/exchange`, 60 s, Secure when `AUTH_SERVICE_URL` is
  https) to a random value whose SHA-256 is the ticket's `binding`.
  `exchange` requires that cookie (constant-time compare) before it pops
  the code, and clears it; a code presented without it is refused with
  `INVALID_TOKEN` and stays usable by its own browser. Without this, an
  attacker could finish their own sign-in, send the victim
  `CLIENT_URL?code=<attacker's code>`, and sign the victim in as the
  attacker. The client calls `exchange` with credentials from a same-site
  origin listed in `CORS_ORIGINS`.
- **Logout everywhere reaches pending sign-ins:** a password reset marks
  the user (`session:revoked:user:{id}`, 5 min); `exchange` refuses a
  ticket whose callback (`at`) came before that mark.

## 9. API surface

| Route | Auth | Notes |
|---|---|---|
| `POST auth/invite` | public (soft) | `{ email }`; creates a pending invite, sends link. `invited_by` = caller when signed in. A registered address, or one with a valid pending invite, gets the normal answer and nothing is created or sent. Returns `{ email, expiresAt }` |
| `POST auth/invite/revoke` | protected (strict) | `{ email }`; owner-only, revokes the caller's pending invite. 404 otherwise |
| `POST auth/signup` | public | `{ token, name, username?, password }`; consumes the invite, creates the user (email verified), auto-issues tokens |
| `POST auth/signin` | public | 403 if unverified |
| `POST auth/password/forgot` | public | Always 200 (unknown email, or the email couldn't be sent) |
| `POST auth/password/reset` | public | Revokes all sessions (refresh tokens and, on strict routes, access tokens); retires other reset links |
| `POST auth/password/change` | protected (strict) | Leaves sessions alone |
| `GET oauth/:provider/start` | public | Returns `{ ok: true, data: { redirect: <provider-url> } }` (JSON, no 302) and sets the `aham_oauth_state` cookie (call it with credentials); optional `?redirect=<url>` sets where the callback lands on success — its origin must be in `OAUTH_REDIRECT_ORIGINS`, else 400 `OAUTH_REDIRECT_NOT_ALLOWED` |
| `GET oauth/:provider/callback` | public | Needs the state cookie from `start`. Redirects to the `redirect` given at `start` (else `CLIENT_URL`) with `?code=...`; failures (including `?error=` from the provider and a missing `code`) always redirect to `CLIENT_URL?error=...` |
| `POST oauth/exchange` | public | One-time code → real tokens (minted now); needs the `aham_oauth_exchange` cookie set by the callback in the same browser (call it with credentials), else 401 `INVALID_TOKEN` |
| `GET user/me` | protected | Full profile minus `hash` |
| `POST user/change/username` | protected (strict) | `{ username }`; set-once, 409 if already set |
| `POST session/refresh` | public | Refresh token in **request body**, not a cookie — chosen so non-browser consumers (mobile apps, other backend services) can use it too; this was a default made without explicit confirmation and flagged as such at the time |
| `POST session/revoke` | public | Refresh token in request body; ends that session (family), its access tokens refused on strict routes |
| `GET health/live`, `health/ready`, `health/details` | public | From `@rniverse/shared`'s `plugin.health()`. Readiness fails only on required connections (Postgres); `notify` shows in `details` only |
| `GET /.well-known/jwks.json` | public | Root path — see §4 exception |

## 10. Error handling & response envelope

Every endpoint returns one of:
```
{ ok: true, data: ... }
{ ok: false, error: { code, message } }
```
produced centrally — route handlers never construct the error shape
themselves. `AppError` wraps a key from a single central registry
(`enums/errors.enum.ts`) into `{ key, code, status_code, message }`; a
global `onError` handler converts it to the envelope above. This must also
catch Elysia's *own* internal errors (validation failures, 404s) and
normalize those into the same envelope — an error path that leaks Elysia's
raw internal error shape instead is a spec violation, not an acceptable
edge case.

Error registry (key → status):
`NOT_FOUND`(404), `VALIDATION_FAILED`(422), `INTERNAL_ERROR`(500),
`UNAUTHORIZED`(401), `INVALID_TOKEN`(401), `INVALID_CREDENTIALS`(401),
`EMAIL_NOT_VERIFIED`(403), `EMAIL_ALREADY_EXISTS`(409),
`USERNAME_ALREADY_EXISTS`(409), `USERNAME_ALREADY_SET`(409),
`VERIFICATION_TOKEN_INVALID`(401), `INVITE_TOKEN_INVALID`(401),
`INVITE_ALREADY_PENDING`(409), `OAUTH_STATE_MISMATCH`(401),
`OAUTH_TOKEN_EXCHANGE_FAILED`(502), `OAUTH_PROFILE_FETCH_FAILED`(502),
`OAUTH_EMAIL_UNVERIFIED`(403), `OAUTH_PROVIDER_UNKNOWN`(404),
`EMAIL_SEND_FAILED`(502), `OAUTH_REDIRECT_NOT_ALLOWED`(400),
`OAUTH_PROVIDER_ERROR`(400).

## 11. CORS

`CORS_ORIGINS` env var: comma-separated allowlist, or the literal `*` to
allow any origin (credentials are then not allowed). The default outside
production is `CLIENT_URL`'s origin. In production `CORS_ORIGINS` is
required and `*` fails boot: the OAuth `start` and `exchange` calls need
credentials (their cookies), so with `*` every sign-in would fail. An
explicit `*` outside production boots with a warning.

## 12. Config

A single frozen `config` object (`src/config.ts`) is the *only* file
permitted to read `process.env`. Every value is exposed through a getter,
not a plain property, matching the `ledger-server` reference project's
rationale (avoids capturing a stale value before `.env` loads; lets tests
override `process.env` after import).

**Production** is `NODE_ENV=production` or `NODE_ENV=prod`. There, the
dev defaults are off: `AUTH_SERVICE_URL`, `CLIENT_URL`,
`NOTIFY_SERVICE_URL`, `CORS_ORIGINS` and `GOOGLE_CLIENT_ID` /
`GOOGLE_CLIENT_SECRET` / `GOOGLE_REDIRECT_URI` are required.
`validateConfig()` reads every setting once at the top of `init()` and
fails boot with the full list of problems (including URLs that don't
parse), instead of booting healthy and failing on the first request.

**Durations:** token lifetimes that aren't a plain day-count are given as a
compact string — `<integer><unit>`, unit one of `s m h d w y` (no months,
no long-form words), e.g. `10s`, `1d`, `1w`, `10y`. `1y` is exactly `365d`.
`duration.toSeconds()` from `@rniverse/utils` parses it to seconds; `config.invite.ttl` returns
that number. `ACCESS_TOKEN_TTL` keeps its own raw string (parsed by `jose`),
`REFRESH_TOKEN_TTL_DAYS` stays a bare integer.

**Invite:** `INVITE_TOKEN_TTL` (default `1d`) → `config.invite.ttl`
(seconds).

**Shape:** related env vars are grouped into nested objects rather than
flat, prefixed properties — `config.url.{auth,client}` (was
`authServiceURL`/`clientURL`), `config.jwt.key.{private,public,id}` and
`config.jwt.ttl.{accessToken,refreshToken}` (was flat `jwt.privateKey` /
`jwt.publicKey` / `jwt.keyId` / `jwt.accessTokenTtl` /
`jwt.refreshTokenTtlDays`), `config.google.client.{id,secret}` (was
`google.clientId`/`google.clientSecret`; `google.redirectURI` stays flat —
see the `URL`/`URI` naming rule in §4). The env var names themselves
(`AUTH_SERVICE_URL`, `JWT_PRIVATE_KEY`, …) are unchanged; only the TS
access path moved.

**Instance name:** `INSTANCE_NAME` (required) → `config.appName`, passed to
`PostgresConnector` as `appName` (`connections/postgres.connection.ts`).

**Notify service:** `NOTIFY_SERVICE_URL` (optional, defaults to
`http://localhost:3001`) → `config.services.notify.url`, wired into
`createRegistry`'s `http:` array as the named client `'notify'`
(`connections/index.ts`). `service$notify.send()` looks it up via
`http().get('notify')` — see §2. `NOTIFY_HEALTH_PATH` (default
`/api/health/ready`) → `config.services.notify.health`, the path the
registry probes for `health/details`.

**Server:** `PORT` (default `3000`, clamped 1–65535) and `HOST` (default
`0.0.0.0`) → `config.server`, passed to `boot()` in `src/index.ts`.

## 13. Deliberately deferred (not built, not in scope for this version)

- Redis (blocklist/cache is Postgres-only for now, by design, swappable
  later)
- A `worker.ts` background process (e.g. for sweeping expired
  `cache_entries` rows)
- Rate limiting on `signin`/`signup`/`invite` — note `auth/invite` is a
  public, unauthenticated endpoint that provisions rows and sends mail
- Bulk invite — `auth/invite` takes one email; a dedicated
  `auth/invite/bulk` with a partial-success response is the intended path
  if one-shot bulk is ever needed
- Any OAuth provider beyond Google (the composition pattern in §8 is the
  intended path for adding more)
- Email templating/branding — invite and password-reset emails are a
  single inline HTML string built inline in the service, no shared layout
  or design system
- A sweep of expired `invites` rows (expiry is already enforced lazily on
  read; this would only be housekeeping, and belongs in the deferred
  `worker.ts`)

## 14. Tests

Integration tests under `tests/` — one file per api file in `tests/api/*.test.ts`
plus `tests/app.test.ts` for cross-cutting concerns (error envelope,
`x-request-id`). Run with `bun run test` (not bare `bun test` — the `pretest`
script must fire).

- `pretest` = `bun run db:main generate && bun run db:test:setup`.
  `db:main generate` (re)creates `src/db/migrations` from `src/db/schema.ts`
  (no-op when already in sync); `setup-test-db.ts` then creates the
  `aham_test` database if missing, drops its `public` / `drizzle` schemas,
  and re-applies the migrations via drizzle's programmatic migrator — a
  clean deterministic reset each run. `src/db/migrations` is git-ignored, so
  this pipeline never assumes it survived a fresh checkout; `src/scripts` is
  committed.
- `.env.test` (git-ignored, loaded on top of `.env` because the `test` script
  sets `NODE_ENV=test`) redirects only `DATABASE_URL` to `aham_test` and sets
  `LOG_LEVEL=silent`.
- `tests/setup.ts` (preloaded via `bunfig.toml`) opens connections once,
  `TRUNCATE`s every table before each test, and spies `service$notify.send`
  to a resolved stub (`{status: 'sent', id: 'test-email-id'}`) for the whole
  run — without this every invite/forgot-password test would otherwise fire
  a real HTTP call to `NOTIFY_SERVICE_URL`, hitting a live `notify` service
  (and, through it, a real Resend send) instead of asserting in isolation.
  A test that needs to assert on the call itself re-spies `service$notify`
  locally.
- Routes are exercised through `app.handle(new Request(...))` — no real socket.
  `src/index.ts` exports `init()` and guards its server bootstrap with
  `import.meta.main` so importing it in a test doesn't start listening.
- `tests/utils.ts` provides the shared harness: `call()`, `signup()` (full
  invite→signup flow), `oauthFlow()` (stubbed start→callback), fetch stubs
  for the provider, `utils$token.random` spies to recover the raw
  invite/reset token that would otherwise only exist inside the email that
  was sent, and direct-DB helpers to age a row (`expireInvite`,
  `expireRefreshToken`, …) or mint an already-expired access token for cases
  that can't be produced through the API.
- Coverage is happy-path + error/edge branches per route: validation bounds,
  `INVALID_TOKEN` vs `UNAUTHORIZED`, expired tokens, invite re-issue after
  expiry/revoke, OAuth account-linking + provider-fetch failures, blocklist
  hits, deleted-user, and the envelope/`x-request-id` invariants. Not covered:
  `EMAIL_NOT_VERIFIED` on signin (unreachable — only OAuth can leave an
  account unverified, and that path errors before signin is possible).

---

## Discrepancies found while writing this document

- **§6, `verify` strict mode** — *resolved in the invite-flow revision.*
  `password/change` now runs under `guard.strict`, which passes the
  already-verified `user` through the blocklist `check`. The guard
  split (`soft` / `base` / `strict`) is the mechanism that lets that one
  route opt in without a strict check leaking onto every protected route.
- **§10, response envelope** — *resolved.* `GET oauth/:provider/start`
  used to return `{ redirect: url }` directly, unlike every other
  successful response. Now wrapped in `ok()` like the rest:
  `{ ok: true, data: { redirect: url } }`.