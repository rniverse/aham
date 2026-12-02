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
| `POST /api/auth/invite` | public¹ | `{ email }` → creates a pending invite, emails the link via the `notify` service. Returns `{ email, expiresAt }` |
| `POST /api/auth/invite/revoke` | protected | `{ email }` → revokes your own pending invite for that address |
| `POST /api/auth/signup` | public | `{ token, name, username?, password }` → completes an invite, creates the user (email already verified), auto-issues tokens |
| `POST /api/auth/signin` | public | Blocked until email is verified |
| `POST /api/auth/password/forgot` | public | Issues a password-reset token |
| `POST /api/auth/password/reset` | public | Resets password, revokes **all** sessions |
| `POST /api/auth/password/change` | protected | Changes password, leaves other sessions alone; strict token check |
| `GET /api/oauth/:provider/start` | public | Returns `{ ok: true, data: { redirect: <provider-url> } }` (JSON, no 302); optional `?redirect=<url>` sets where the callback lands on success |
| `GET /api/oauth/:provider/callback` | public | Handles the provider callback, redirects to the `redirect` given at `start` (else `CLIENT_URL`) with `?code=...`; failures redirect to `CLIENT_URL?error=...` |
| `POST /api/oauth/exchange` | public | Trades the one-time `code` above for real tokens |
| `GET /api/user/me` | protected | Current user profile |
| `POST /api/user/change/username` | protected | `{ username }` → sets the username once; fails if already set |
| `POST /api/session/refresh` | public | Rotates the refresh token; reusing an already-rotated one revokes the whole session family |
| `POST /api/session/revoke` | public | Logout |
| `GET /api/health/live` | public | Liveness probe |
| `GET /api/health/ready` | public | Readiness probe — fails only on required connections (Postgres) |
| `GET /api/health/details` | public | Per-connection status, including the `notify` service |
| `GET /.well-known/jwks.json` | public | Root path, not under `/api` — this is a fixed spec path |

Protected routes need `Authorization: Bearer <accessToken>`.

¹ `auth/invite` uses a *soft* guard: no token is fine (self-signup), a valid
token attributes the invite to the caller, a bad token is treated as no token.

## Signup flow

1. `POST /api/auth/invite { email }` — anyone for themselves, or a signed-in
   user inviting someone else. One pending `invites` row, one hashed token,
   one link (`CLIENT_URL?token=…`).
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
  provider of its own. If notify is down, those routes fail with
  `EMAIL_SEND_FAILED`.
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
