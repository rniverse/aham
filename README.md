# aham

Central authentication service. Issues RS256-signed JWTs and publishes a public
JWKS endpoint, so any other service — regardless of language or stack — can
verify tokens locally without calling back to this service on every request.

## Setup

```bash
bun install
                              # needs a running Postgres (no compose file here)
                              # and the notify service for invite/reset email
bun run generate-keys         # prints JWT_PRIVATE_KEY / JWT_PUBLIC_KEY
cp .env.example .env          # then paste in the two keys above, plus your
                               # own Google OAuth credentials if you want that
bun run db:main generate      # generate the initial migration
bun run db:main migrate       # apply it
bun run dev
```

## Endpoints

| Route | Auth | Purpose |
|---|---|---|
| `POST /api/auth/invite` | public¹ | `{ email }` → creates a pending invite, emails the link via the `notify` service. Returns `{ email, expiresAt }` — also for an address that already has an account (nothing is sent then), and for an address with a pending invite (nothing new is created or sent then) — so the route can't be used to probe for accounts |
| `POST /api/auth/invite/revoke` | protected (strict) | `{ email }` → revokes your own pending invite for that address |
| `POST /api/auth/signup` | public | `{ token, name, username?, password }` → completes an invite, creates the user (email already verified), auto-issues tokens |
| `POST /api/auth/signin` | public | Blocked until email is verified |
| `POST /api/auth/password/forgot` | public | Issues a password-reset token; always 200 (unknown email, or the email couldn't be sent) |
| `POST /api/auth/password/reset` | public | Resets password, revokes **all** sessions (refresh tokens, and access tokens on strict routes); older reset links stop working |
| `POST /api/auth/password/change` | protected | Changes password, leaves other sessions alone; strict token check |
| `GET /api/oauth/:provider/start` | public | `?code_challenge=<S256>` (required; `code_challenge_method`, if sent, must be `S256`) → `{ ok: true, data: { redirect: <provider-url> } }` (JSON, no 302). Optional `redirect=<url>` sets where the callback lands on success; its origin must be in `OAUTH_REDIRECT_ORIGINS` (default: `CLIENT_URL`'s origin), else 400 `OAUTH_REDIRECT_NOT_ALLOWED` |
| `GET /api/oauth/:provider/callback` | public | Handles the provider callback, verifies the ID token and redirects to the `redirect` given at `start` (else `CLIENT_URL`) with `?code=...`. Failures redirect to `CLIENT_URL?error=...` (`OAUTH_CANCELLED` when the user cancels) |
| `POST /api/oauth/exchange` | public | `{ code, code_verifier }` → tokens (the session is created here). A wrong verifier gives 401 and leaves the code usable. Redeeming a used code again, with its verifier, revokes the session it issued. A password reset between callback and exchange also gives 401 |
| `GET /api/user/me` | protected | Current user profile |
| `POST /api/user/change/username` | protected (strict) | `{ username }` → sets the username once; fails if already set |
| `POST /api/session/refresh` | public | Rotates the refresh token; reusing an already-rotated one revokes the whole session family — except within 30 s of its rotation *and* presented from the same IP and User-Agent as the request that rotated it (another tab of the same browser), which only gets a 401 |
| `POST /api/session/revoke` | public | Logout: ends that session (family); its access tokens are refused on strict routes |
| `GET /api/health/live` | public | Liveness probe |
| `GET /api/health/ready` | public | Readiness probe — fails only on required connections (Postgres) |
| `GET /api/health/details` | public | Per-connection status, including the `notify` service |
| `GET /.well-known/jwks.json` | public | Root path, not under `/api` — this is a fixed spec path |

Protected routes need `Authorization: Bearer <accessToken>`. *Strict* routes
also refuse a token whose session was ended (logout, password reset, or a
detected refresh-token reuse). Only aham's own strict routes check this:
base routes, and other services that verify tokens with the JWKS, accept an
access token until it expires (15 min).

¹ `auth/invite` uses a *soft* guard: no token is fine (self-signup), a valid
token attributes the invite to the caller, a bad token is treated as no token.

**Client flow (PKCE, RFC 7636).** No cookies and no credentialed requests.
A client on another origin only has to be listed in `CORS_ORIGINS`.

1. Make a **new** `code_verifier` for every sign-in (43 random base64url
   characters) and keep it where only this browser can read it (for example
   `sessionStorage`). Compute `code_challenge = base64url(SHA-256(verifier))`.
2. `fetch('<aham>/api/oauth/google/start?code_challenge=<challenge>')`, then
   send the browser to `data.redirect`.
3. The provider returns to aham's callback, which redirects to the client with
   `?code=…` (or `?error=…`).
4. Within 60 s (`OAUTH_CODE_TTL`), `POST <aham>/api/oauth/exchange` with
   `{ "code": "…", "code_verifier": "…" }` → `{ accessToken, refreshToken }`.
   Call it **once** per code and do not retry: a second call with the same
   verifier counts as code reuse and ends the session the first one got.

The verifier is what protects against login CSRF: a code from someone else's
sign-in does not match your verifier. A client that reuses one verifier, or
takes it from the URL, loses that protection.

**Smoke test against real Google** (needs a running aham and real
`GOOGLE_*` settings): `bun run oauth:smoke`, or `bun run oauth:smoke -- --all`.

## Upgrading

`INVITE_TOKEN_TTL` is now `INVITE_TTL`, and `REFRESH_TOKEN_TTL_DAYS=30` is now
`REFRESH_TOKEN_TTL=30d`. Boot fails while an old name is set.
`ACCESS_TOKEN_TTL` takes `<integer><unit>` only, at most `12h`.

## Signup flow

1. `POST /api/auth/invite { email }` — anyone for themselves, or a signed-in
   user inviting someone else. One pending `invites` row, one hashed token,
   one link (`CLIENT_URL` with `token` added to its query).
2. The recipient opens the link and `POST /api/auth/signup { token, name,
   username?, password }`. The user row is created here, with the email
   already marked verified (the link was the proof), the invite flipped to
   `accepted`, and an access + refresh pair returned.

`username` may be skipped at step 2 and set later, once, via
`POST /api/user/change/username`. There is no separate email-verification
endpoint — the invite link is it.

## Known gaps / things to do before production

- **Email depends on the `notify` service.** Invite and password-reset
  emails go through `service$notify.send` to notify's
  `/api/notification/send/sync` (`NOTIFY_SERVICE_URL`); aham has no email
  provider of its own. If notify is down, those routes still answer 200 (a
  different answer would reveal which addresses have accounts); the
  failure is logged and the unsent invite / reset token is dropped, so the
  user can simply retry.
- **Migrations are not committed** (`src/db/migrations` is git-ignored and
  regenerated). Schema changes — e.g. the indexes and the partial unique
  index `invites_email_pending_unique` — reach the test database through
  `bun run test`'s `pretest`, but a production database needs its own
  migration; creating the partial unique index fails if an address already
  has two `pending` invites, so expire the extras first.
- **No rate limiting** on `signin` / `signup` / `invite` — not built yet.
  `auth/invite` is public and unauthenticated, so it's an open row-creation
  and email-send surface until that lands.
- **No bulk invite.** `auth/invite` takes a single email; invite N people
  with N requests. `auth/invite/bulk` is the intended path if one-shot bulk
  is ever needed.
- Only Google is wired as an OAuth provider. Adding another is: copy
  `src/services/oauth/google.service.ts`, supply that provider's URLs/scopes/
  profile mapping to `oauth$base.create(...)`, register it in
  `src/services/oauth/index.ts`.
