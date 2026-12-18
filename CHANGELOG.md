# Changelog

## Unreleased — review/hardening

### Security
- **OAuth sign-in is decided by the provider account id, not the email.** A
  linked `(provider, sub)` always signs in as the user it is linked to. The
  provider email is only used for an identity seen for the first time, and
  only if the provider marks it verified; it is NFC-normalized and
  lowercased first. Before, a linked provider account reporting another
  user's (even unverified) address signed in as that user.
- **OAuth state is bound to the browser** with the `aham_oauth_state` cookie
  (HttpOnly, SameSite=Lax, `Path=/api/oauth`, Secure outside tests) set by
  `GET /api/oauth/:provider/start`; the callback refuses a state without the
  matching cookie. Google sign-ins use PKCE (S256).
  **Client change:** call `start` with credentials
  (`fetch(url, { credentials: 'include' })`) from an origin in
  `CORS_ORIGINS`, with aham same-site with the client.
- **No tokens are stored for the OAuth exchange code.** The code now stands
  for `{ userId, ip, userAgent }`; `POST /api/oauth/exchange` mints the
  session. Expired cache rows are swept on every new state or code.
- **Logout and password reset reach access tokens.** `session/revoke`
  blocklists the session's family; `password/reset` blocklists every family
  that could still hold a live access token. Strict routes refuse those
  tokens. `user/change/username` and `auth/invite/revoke` are now strict.
- **No account enumeration:** `POST /api/auth/invite` answers 200 with the
  usual `{ email, expiresAt }` for an address that already has an account
  (nothing is sent; was 409 `EMAIL_ALREADY_EXISTS`), and invite / forgot
  answer 200 when the email can't be sent (was 502 `EMAIL_SEND_FAILED`).
- Using a reset link retires the user's other unused reset links.
- Signup checks the invite token before hashing the password.
- The attacker-supplied `redirect` is no longer logged verbatim.

### Fixed
- Concurrent refreshes with one token no longer log the user out: a token
  rotated less than 30 s ago only gets a 401, without the family kill.
  Claim, issue and `replaced_by` run in one transaction.
- A changed provider email no longer creates an orphan user (and a 500).
- Two first-time OAuth callbacks at once both succeed, as one user.
- Concurrent invites for one address leave one pending invite (partial
  unique index `invites_email_pending_unique`; the losers get 409).
- An invite whose email failed is dropped, so a retry isn't blocked by
  `INVITE_ALREADY_PENDING`.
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
  `CORS_ORIGINS` (no `*` default) and `GOOGLE_CLIENT_ID` /
  `GOOGLE_CLIENT_SECRET` / `GOOGLE_REDIRECT_URI`.
- New error `OAUTH_PROVIDER_ERROR` (400), appended to the registry.
- Indexes: `refresh_tokens(family_id)`, `refresh_tokens(user_id)`,
  `verification_tokens(user_id)`, `cache_entries(expires_at)`, and the
  partial unique `invites(email) WHERE status = 'pending'`.
  **Production needs a migration** for these (migrations are not committed).
- Removed dead code: `service$user.update`, `service$cache.remove`, the
  `mask` re-export.
