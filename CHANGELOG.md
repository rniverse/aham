# Changelog

## Unreleased — PKCE client binding and ID token verification

### Breaking
- **OAuth clients use PKCE instead of cookies.** `GET
  /api/oauth/:provider/start` requires `code_challenge` (S256), and `POST
  /api/oauth/exchange` requires `code_verifier`. The `aham_oauth_state` and
  `aham_oauth_exchange` cookies are gone. This replaces the cookie
  instructions in the section below.
- **Env renames:** `INVITE_TOKEN_TTL` to `INVITE_TTL`,
  `REFRESH_TOKEN_TTL_DAYS` to `REFRESH_TOKEN_TTL` (with a unit, e.g. `30d`).
  Boot fails while an old name is set.
- **`INVITE_TTL` is capped** at `90d`; a longer value fails boot.
- **`ACCESS_TOKEN_TTL` format:** `<integer><unit>` only (`15m`), at most
  `12h`. Values like `900`, `15 minutes` or `1h30m` now fail boot.
- **Error codes:** `OAUTH_PROFILE_FETCH_FAILED` is replaced by
  `OAUTH_ID_TOKEN_INVALID` (same numeric code). A cancelled sign-in is now
  `OAUTH_CANCELLED` (was `OAUTH_PROVIDER_ERROR`).

### Security
- The provider identity comes from a verified ID token (signature, issuer,
  audience, expiry, nonce), not from the userinfo endpoint.
- Redeeming a used exchange code again, with its verifier, revokes the session
  family it issued.

### Added
- `PASSWORD_RESET_TTL`, `FAMILY_BLOCKLIST_TTL`, `OAUTH_STATE_TTL`,
  `OAUTH_CODE_TTL`, `OAUTH_CODE_USED_TTL`; `bun run oauth:smoke`.

## Review/hardening

### Security
- **OAuth sign-in is decided by the provider account id, not the email.** A
  linked `(provider, sub)` always signs in as the user it is linked to. The
  provider email is only used for an identity seen for the first time, and
  only if the provider marks it verified; it is NFC-normalized and
  lowercased first. Before, a linked provider account reporting another
  user's (even unverified) address signed in as that user.
- **OAuth state is bound to the browser** with the `aham_oauth_state` cookie
  (HttpOnly, SameSite=Lax, `Path=/api/oauth`) set by
  `GET /api/oauth/:provider/start`; the callback refuses a state without the
  matching cookie. Google sign-ins use PKCE (S256).
- **The OAuth exchange code is bound to the browser too.** The callback sets
  `aham_oauth_exchange` (HttpOnly, SameSite=Lax, `Path=/api/oauth/exchange`,
  60 s) next to the code; `POST /api/oauth/exchange` refuses a code without
  that browser's cookie (401 `INVALID_TOKEN`, the code stays usable by its
  own browser). Before, a code from an attacker's own sign-in, sent to a
  victim as `CLIENT_URL?code=…`, signed the victim in as the attacker.
- Both OAuth cookies are Secure when `AUTH_SERVICE_URL` is https (was:
  whenever `NODE_ENV` wasn't `test`, which broke http staging), and are
  cleared with the path they were set with (a plain remove sent `Path=/`
  and cleared nothing).
- **Client change:** call `GET /api/oauth/:provider/start` **and**
  `POST /api/oauth/exchange` with credentials
  (`fetch(url, { credentials: 'include' })`) from a same-site origin listed
  in `CORS_ORIGINS` (aham at e.g. `auth.example.com`, the client at
  `app.example.com`), and exchange within 60 s in the same browser.
- **No tokens are stored for the OAuth exchange code.** The code now stands
  for `{ userId, ip, userAgent }`; `POST /api/oauth/exchange` mints the
  session. Expired cache rows are swept on every new state or code.
- **Logout and password reset reach access tokens on aham's strict
  routes.** `session/revoke` blocklists the session's family;
  `password/reset` blocklists every family that could still hold a live
  access token. aham's strict routes refuse those tokens; its base routes
  and other services verifying with the JWKS still accept them until they
  expire. `user/change/username` and `auth/invite/revoke` are now strict.
- A password reset also ends OAuth sign-ins under way: a code issued before
  the reset is refused at `exchange`.
- **No account enumeration:** `POST /api/auth/invite` answers 200 with the
  usual `{ email, expiresAt }` for an address that already has an account
  (nothing is sent; was 409 `EMAIL_ALREADY_EXISTS`) and for an address
  with a pending invite (nothing new is created or sent; was 409
  `INVITE_ALREADY_PENDING`, which told unknown addresses from registered
  ones), and invite / forgot answer 200 when the email can't be sent (was
  502 `EMAIL_SEND_FAILED`).
- **Refresh-token reuse within the 30 s grace window** kills the family
  unless the token is presented from the same IP and User-Agent as the
  request that rotated it. Before, a thief who refreshed first kept the
  session while the real client only got a 401.
- Using a reset link retires the user's other unused reset links.
- Signup checks the invite token before hashing the password.
- The attacker-supplied `redirect` is no longer logged verbatim.

### Fixed
- Concurrent refreshes with one token (two tabs of one browser) no longer
  log the user out: a token rotated less than 30 s ago, presented again by
  the same client, only gets a 401, without the family kill. A client
  whose own refresh response was dropped still gets a 401.
  Claim, issue and `replaced_by` run in one transaction.
- A changed provider email no longer creates an orphan user (and a 500).
- Two first-time OAuth callbacks at once both succeed, as one user.
- Concurrent invites for one address leave one pending invite and send one
  email (partial unique index `invites_email_pending_unique`; the losers
  get the usual 200).
- An invite whose email failed is dropped, so a retry sends a new one.
- A failing cache sweep no longer fails `/start` or the callback (logged,
  skipped).
- A failed first dummy hash is no longer cached (every unknown-email
  sign-in returned 500).
- OAuth callback with `?error=` (cancelled at the provider) or no `code`
  redirects to `CLIENT_URL?error=OAUTH_PROVIDER_ERROR` (was a 422 JSON).
- Invite and reset links keep a query string already in `CLIENT_URL`.
- `session/revoke` no longer rewrites `revoked_at` of an already-revoked
  token.

### Changed
- Names accept letters of any script with combining marks, digits, and
  words joined by one space, `.`, `-` or apostrophe (José, O'Brien,
  Anne-Marie, 李雷); stored NFC. A provider display name that doesn't pass
  is stored as `null`.
- Passwords: 8–128 characters (was 8–32), NFC-normalized at signup, reset,
  change, and signin (`password` / `current`). A password set before this
  change from non-NFC input no longer matches; reset it.
- Emails in requests are NFC-normalized before lowercasing.
- Config is validated once at boot (`validateConfig()` in `init()`).
  `NODE_ENV=prod` counts as production like `production`. Production
  requires `AUTH_SERVICE_URL`, `CLIENT_URL`, `NOTIFY_SERVICE_URL`,
  `CORS_ORIGINS` and `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` /
  `GOOGLE_REDIRECT_URI`.
- `CORS_ORIGINS`: `*` fails boot in production (it allows no credentials,
  so every OAuth sign-in would fail). The default outside production is
  now `CLIENT_URL`'s origin (was `*`); `.env.example` follows.
- New error `OAUTH_PROVIDER_ERROR` (400), appended to the registry.
- Indexes: `refresh_tokens(family_id)`, `refresh_tokens(user_id)`,
  `verification_tokens(user_id)`, `cache_entries(expires_at)`, and the
  partial unique `invites(email) WHERE status = 'pending'`.
  **Production needs a migration** for these (migrations are not committed).
- Removed dead code: `service$user.update`, `service$cache.remove`, the
  `mask` re-export.
