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
| `POST /api/auth/invite` | public¹ | `{ email }` → creates a pending invite, emails the link via the `notify` service. Returns `{ email, expiresAt }` — also for an address that already has an account (nothing is sent then), so the route can't be used to probe for accounts. 409 `INVITE_ALREADY_PENDING` while an invite for the address is pending |
| `POST /api/auth/invite/revoke` | protected (strict) | `{ email }` → revokes your own pending invite for that address |
| `POST /api/auth/signup` | public | `{ token, name, username?, password }` → completes an invite, creates the user (email already verified), auto-issues tokens |
| `POST /api/auth/signin` | public | Blocked until email is verified |
| `POST /api/auth/password/forgot` | public | Issues a password-reset token; always 200 (unknown email, or the email couldn't be sent) |
| `POST /api/auth/password/reset` | public | Resets password, revokes **all** sessions (refresh tokens, and access tokens on strict routes); older reset links stop working |
| `POST /api/auth/password/change` | protected | Changes password, leaves other sessions alone; strict token check |
| `GET /api/oauth/:provider/start` | public | Returns `{ ok: true, data: { redirect: <provider-url> } }` (JSON, no 302) and sets the `aham_oauth_state` cookie²; optional `?redirect=<url>` sets where the callback lands on success — its origin must be in `OAUTH_REDIRECT_ORIGINS` (default: `CLIENT_URL`'s origin), else 400 `OAUTH_REDIRECT_NOT_ALLOWED` |
| `GET /api/oauth/:provider/callback` | public | Handles the provider callback (needs the state cookie), redirects to the `redirect` given at `start` (else `CLIENT_URL`) with `?code=...`; failures — including a cancelled sign-in (`?error=` from the provider, `OAUTH_PROVIDER_ERROR`) — redirect to `CLIENT_URL?error=...` |
| `POST /api/oauth/exchange` | public | Trades the one-time `code` above for real tokens (the session is created here; nothing token-like is stored under the code) |
| `GET /api/user/me` | protected | Current user profile |
| `POST /api/user/change/username` | protected (strict) | `{ username }` → sets the username once; fails if already set |
| `POST /api/session/refresh` | public | Rotates the refresh token; reusing an already-rotated one revokes the whole session family — except within 30 s of its rotation, which is a concurrent refresh and only gets a 401 |
| `POST /api/session/revoke` | public | Logout: ends that session (family); its access tokens are refused on strict routes |
| `GET /api/health/live` | public | Liveness probe |
| `GET /api/health/ready` | public | Readiness probe — fails only on required connections (Postgres) |
| `GET /api/health/details` | public | Per-connection status, including the `notify` service |
| `GET /.well-known/jwks.json` | public | Root path, not under `/api` — this is a fixed spec path |

Protected routes need `Authorization: Bearer <accessToken>`. *Strict* routes
also refuse a token whose session was ended (logout, password reset, or a
detected refresh-token reuse).

¹ `auth/invite` uses a *soft* guard: no token is fine (self-signup), a valid
token attributes the invite to the caller, a bad token is treated as no token.

² The state cookie (HttpOnly, SameSite=Lax, `Path=/api/oauth`, Secure
outside tests) ties the callback to the browser that started the sign-in
(login-CSRF protection); Google sign-ins also use PKCE (S256). So call
`start` with credentials — `fetch(url, { credentials: 'include' })` — from
an origin listed in `CORS_ORIGINS`, and serve aham same-site with the
client (e.g. `auth.example.com` and `app.example.com`).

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
