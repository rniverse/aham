import { describe, expect, it, spyOn } from 'bun:test';
import { createHash } from 'node:crypto';
import { config } from '@config';
import { pg } from '@connections';
import {
	cache_entries,
	invites,
	oauth_accounts,
	refresh_tokens,
	users,
} from '@db/schema';
import { enum$error } from '@enums/errors.enum';
import { eq, like, lte } from '@rniverse/connectors/drizzle';
import { service$cache } from '@services/cache.service';
import {
	call,
	exchange,
	getApp,
	insertUser,
	jwtSub,
	mockGoogleOAuth,
	oauthCallback,
	oauthFlow,
	oauthStart,
	requestPasswordReset,
	signup,
	stateFromUrl,
	uniqueEmail,
} from '../utils';

describe('GET /api/oauth/:provider/start', () => {
	it('returns a google auth url with the expected query params', async () => {
		const app = await getApp();
		const res = await app.handle(
			new Request('http://localhost/api/oauth/google/start'),
		);
		expect(res.status).toBe(200);

		const { data } = (await res.json()) as { data: { redirect: string } };
		const url = new URL(data.redirect);
		expect(url.origin).toBe('https://accounts.google.com');
		expect(url.searchParams.get('response_type')).toBe('code');
		expect(url.searchParams.get('scope')).toContain('email');
		expect(stateFromUrl(url.href).length).toBeGreaterThan(0);
	});

	it('callback redirects to the custom ?redirect= url when provided', async () => {
		const app = await getApp();
		const email = uniqueEmail('redir');
		// An allowed origin (the client app's, by default) with its own path.
		const custom = `${new URL(config.url.client).origin}/after-sign-in`;
		const spy = mockGoogleOAuth({ email });
		try {
			const start = await oauthStart(
				app,
				'google',
				`?redirect=${encodeURIComponent(custom)}`,
			);
			const cb = await oauthCallback(app, `code=fake&state=${start.state}`, {
				cookie: start.cookie,
			});
			const loc = new URL(cb.headers.get('location') ?? '');
			expect(`${loc.origin}${loc.pathname}`).toBe(custom);
			expect(loc.searchParams.get('code')).toBeTruthy();
		} finally {
			spy.mockRestore();
		}
	});

	it('404 for an unknown provider', async () => {
		const app = await getApp();
		const res = await app.handle(
			new Request('http://localhost/api/oauth/github/start'),
		);
		expect(res.status).toBe(404);
	});
});

describe('oauth callback — new user', () => {
	it('provisions a verified user and issues tokens via the one-time code', async () => {
		const app = await getApp();
		const email = uniqueEmail('gg');
		const flow = await oauthFlow(app, {
			email,
			name: 'Google Person',
		});
		expect(flow.status).toBe(302);
		expect(flow.code).toBeTruthy();

		const ex = await exchange(app, flow.code, flow.exchangeCookie);
		expect(ex.status).toBe(200);
		expect(typeof ex.body.data.accessToken).toBe('string');
		expect(typeof ex.body.data.refreshToken).toBe('string');
		expect(ex.body.data.id).toBeUndefined();

		const me = await call(app, 'GET', '/api/user/me', {
			token: ex.body.data.accessToken,
		});
		expect(me.body.data.email).toBe(email);
		expect(me.body.data.name).toBe('Google Person');
		expect(me.body.data.email_verified_at).not.toBeNull();

		const [link] = await pg()
			.select()
			.from(oauth_accounts)
			.where(eq(oauth_accounts.user_id, me.body.data.id));
		expect(link.provider).toBe('google');
	});

	it('expires a pending invite for the same email', async () => {
		const app = await getApp();
		const email = uniqueEmail('gg');
		await call(app, 'POST', '/api/auth/invite', { body: { email } });

		await oauthFlow(app, { email });

		const [inv] = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, email));
		expect(inv.status).toBe('expired');
	});

	it('creates no user when the provider email is unverified', async () => {
		const app = await getApp();
		const email = uniqueEmail('gg');
		const { status, error } = await oauthFlow(app, {
			email,
			email_verified: false,
		});
		expect(status).toBe(302);
		expect(error).toBe('OAUTH_EMAIL_UNVERIFIED');

		const rows = await pg().select().from(users).where(eq(users.email, email));
		expect(rows).toHaveLength(0);
	});
});

describe('oauth start — redirect allowlist', () => {
	it('refuses a redirect to another origin (it would receive the exchange code)', async () => {
		const app = await getApp();
		const res = await app.handle(
			new Request(
				`http://localhost/api/oauth/google/start?redirect=${encodeURIComponent('https://evil.example/steal')}`,
			),
		);
		const body = (await res.json()) as { ok: boolean; error: { code: string } };
		expect(res.status).toBe(400);
		expect(body.error.code).toBe(enum$error.codes.OAUTH_REDIRECT_NOT_ALLOWED);
	});
});

describe('oauth callback — existing user', () => {
	it('links the provider account when the emails match and are verified', async () => {
		const app = await getApp();
		const existing = await signup(app);

		const { status, error, code } = await oauthFlow(app, {
			email: existing.email,
			name: 'Linked',
		});
		expect(status).toBe(302);
		expect(error).toBeNull();
		expect(code).toBeTruthy();

		const links = await pg()
			.select()
			.from(oauth_accounts)
			.where(eq(oauth_accounts.user_id, existing.id));
		expect(links).toHaveLength(1);
		expect(links[0].provider).toBe('google');
	});

	it('is idempotent — a second login does not create a duplicate link', async () => {
		const app = await getApp();
		const existing = await signup(app);
		await oauthFlow(app, { email: existing.email });
		await oauthFlow(app, { email: existing.email });

		const links = await pg()
			.select()
			.from(oauth_accounts)
			.where(eq(oauth_accounts.user_id, existing.id));
		expect(links).toHaveLength(1);
	});

	it('refuses to link when the provider email is unverified', async () => {
		const app = await getApp();
		const existing = await signup(app);
		const { status, error } = await oauthFlow(app, {
			email: existing.email,
			email_verified: false,
		});
		expect(status).toBe(302);
		expect(error).toBe('OAUTH_EMAIL_UNVERIFIED');

		const links = await pg()
			.select()
			.from(oauth_accounts)
			.where(eq(oauth_accounts.user_id, existing.id));
		expect(links).toHaveLength(0);
	});
});

describe('oauth callback — failures', () => {
	it('redirects with ?error=OAUTH_STATE_MISMATCH on an unknown state', async () => {
		const app = await getApp();
		const cb = await app.handle(
			new Request(
				'http://localhost/api/oauth/google/callback?code=fake&state=bogus',
			),
		);
		expect(cb.status).toBe(302);
		expect(
			new URL(cb.headers.get('location') ?? '').searchParams.get('error'),
		).toBe('OAUTH_STATE_MISMATCH');
	});

	it('a state is single-use', async () => {
		const app = await getApp();
		// a full successful flow consumes the state...
		const { state, cookie, error } = await oauthFlow(app, {
			email: uniqueEmail('gg'),
		});
		expect(error).toBeNull();

		// ...replaying it, even with its cookie, now fails the state check
		// (before any provider call)
		const replay = await oauthCallback(app, `code=fake&state=${state}`, {
			cookie,
		});
		expect(
			new URL(replay.headers.get('location') ?? '').searchParams.get('error'),
		).toBe('OAUTH_STATE_MISMATCH');
	});

	it('redirects with ?error=OAUTH_TOKEN_EXCHANGE_FAILED when the token call fails', async () => {
		const app = await getApp();
		const { status, error } = await oauthFlow(
			app,
			{ email: uniqueEmail('gg') },
			{ failAt: 'token' },
		);
		expect(status).toBe(302);
		expect(error).toBe('OAUTH_TOKEN_EXCHANGE_FAILED');
	});

	it('redirects with ?error=OAUTH_PROFILE_FETCH_FAILED when userinfo fails', async () => {
		const app = await getApp();
		const { status, error } = await oauthFlow(
			app,
			{ email: uniqueEmail('gg') },
			{ failAt: 'userinfo' },
		);
		expect(status).toBe(302);
		expect(error).toBe('OAUTH_PROFILE_FETCH_FAILED');
	});

	it('redirects with ?error=OAUTH_PROVIDER_UNKNOWN for an unknown provider', async () => {
		const app = await getApp();
		const cb = await app.handle(
			new Request(
				'http://localhost/api/oauth/github/callback?code=fake&state=anything',
			),
		);
		expect(cb.status).toBe(302);
		expect(
			new URL(cb.headers.get('location') ?? '').searchParams.get('error'),
		).toBe('OAUTH_PROVIDER_UNKNOWN');
	});

	it('redirects with an error (not a 422) when code and state are missing', async () => {
		const app = await getApp();
		const res = await app.handle(
			new Request('http://localhost/api/oauth/google/callback'),
		);
		expect(res.status).toBe(302);
		expect(
			new URL(res.headers.get('location') ?? '').searchParams.get('error'),
		).toBe('OAUTH_STATE_MISMATCH');
	});
});

describe('POST /api/oauth/exchange', () => {
	it('401 for an unknown code', async () => {
		const app = await getApp();
		const { status } = await call(app, 'POST', '/api/oauth/exchange', {
			body: { code: 'never-issued' },
		});
		expect(status).toBe(401);
	});

	it('the one-time code cannot be exchanged twice', async () => {
		const app = await getApp();
		const flow = await oauthFlow(app, { email: uniqueEmail('gg') });
		const first = await exchange(app, flow.code, flow.exchangeCookie);
		expect(first.status).toBe(200);
		const second = await exchange(app, flow.code, flow.exchangeCookie);
		expect(second.status).toBe(401);
	});

	it('422 when code is missing', async () => {
		const app = await getApp();
		const { status } = await call(app, 'POST', '/api/oauth/exchange', {
			body: {},
		});
		expect(status).toBe(422);
	});
});

// --- review/hardening regressions ----------------------------------------

/** Exchange a flow's code from the browser that ran it (with its cookie). */
const exchangeFor = async (flow: {
	code: string | null;
	exchangeCookie: string;
}) => exchange(await getApp(), flow.code, flow.exchangeCookie);

describe('oauth callback — the provider account id decides who signs in', () => {
	it('a linked account whose provider email now names someone else signs in as its own user, never the other one', async () => {
		const app = await getApp();
		// attacker links Google sub S to their own account
		const first = await oauthFlow(app, {
			sub: 'S-attacker',
			email: uniqueEmail('att'),
		});
		const attacker = await exchangeFor(first);
		const attackerId = jwtSub(attacker.body.data.accessToken);

		// then makes the provider report the victim's address, unverified
		const victim = await signup(app);
		const r = await oauthFlow(app, {
			sub: 'S-attacker',
			email: victim.email,
			email_verified: false,
		});
		const ex = await exchangeFor(r);
		expect(ex.status).toBe(200);
		const sub = jwtSub(ex.body.data.accessToken);
		expect(sub).toBe(attackerId);
		expect(sub).not.toBe(victim.id);

		// and nothing was linked to the victim
		const links = await pg()
			.select()
			.from(oauth_accounts)
			.where(eq(oauth_accounts.user_id, victim.id));
		expect(links).toHaveLength(0);
	});

	it('the same holds when the provider claims the victim address is verified', async () => {
		const app = await getApp();
		const first = await oauthFlow(app, {
			sub: 'S-att2',
			email: uniqueEmail('att'),
		});
		const attackerId = jwtSub((await exchangeFor(first)).body.data.accessToken);
		const victim = await signup(app);
		const r = await oauthFlow(app, { sub: 'S-att2', email: victim.email });
		const sub = jwtSub((await exchangeFor(r)).body.data.accessToken);
		expect(sub).toBe(attackerId);
	});

	it('a changed provider email signs in as the linked user and leaves no orphan account', async () => {
		const app = await getApp();
		const firstEmail = uniqueEmail('first');
		const first = await oauthFlow(app, { sub: 'S-move', email: firstEmail });
		const ownerId = jwtSub((await exchangeFor(first)).body.data.accessToken);

		const secondEmail = uniqueEmail('second');
		const second = await oauthFlow(app, { sub: 'S-move', email: secondEmail });
		expect(second.error).toBeNull();
		const ex = await exchangeFor(second);
		expect(ex.status).toBe(200);
		expect(jwtSub(ex.body.data.accessToken)).toBe(ownerId);

		const orphans = await pg()
			.select()
			.from(users)
			.where(eq(users.email, secondEmail));
		expect(orphans).toHaveLength(0);

		// the new address is still free for its real owner
		const invite = await call(app, 'POST', '/api/auth/invite', {
			body: { email: secondEmail },
		});
		expect(invite.status).toBe(200);
		const [pending] = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, secondEmail));
		expect(pending.status).toBe('pending');
	});

	it('a provider email in another case links to the existing account (no duplicate)', async () => {
		const app = await getApp();
		const existing = await signup(app);
		const r = await oauthFlow(app, {
			sub: 'S-case',
			email: existing.email.toUpperCase(),
		});
		expect(r.error).toBeNull();
		const ex = await exchangeFor(r);
		expect(jwtSub(ex.body.data.accessToken)).toBe(existing.id);

		const all = await pg().select().from(users);
		expect(
			all.filter((u) => u.email.toLowerCase() === existing.email),
		).toHaveLength(1);
	});

	it('a provider email in decomposed Unicode (non-NFC) matches the NFC account', async () => {
		const app = await getApp();
		const local = `jose\u0301-${Date.now().toString(36)}`; // "josé", decomposed
		const stored = `${local.normalize('NFC')}@example.com`;
		const existing = await insertUser({ email: stored });
		const r = await oauthFlow(app, {
			sub: 'S-nfc',
			email: `${local.toUpperCase()}@EXAMPLE.COM`,
		});
		expect(r.error).toBeNull();
		const ex = await exchangeFor(r);
		expect(jwtSub(ex.body.data.accessToken)).toBe(existing.id);
	});

	it('two first sign-ins with one new account at once both succeed, as one user', async () => {
		const app = await getApp();
		const email = uniqueEmail('twin');
		const spy = mockGoogleOAuth({ sub: 'S-twin', email });
		try {
			const [a, b] = await Promise.all([oauthStart(app), oauthStart(app)]);
			const results = await Promise.all(
				[a, b].map((s) =>
					oauthCallback(app, `code=fake&state=${s.state}`, {
						cookie: s.cookie,
					}),
				),
			);
			for (const res of results) {
				const loc = new URL(res.headers.get('location') ?? '');
				expect(loc.searchParams.get('error')).toBeNull();
				expect(loc.searchParams.get('code')).toBeTruthy();
			}
		} finally {
			spy.mockRestore();
		}
		const rows = await pg().select().from(users).where(eq(users.email, email));
		expect(rows).toHaveLength(1);
		const links = await pg()
			.select()
			.from(oauth_accounts)
			.where(eq(oauth_accounts.user_id, rows[0].id));
		expect(links).toHaveLength(1);
	});

	it('keeps a provider display name only if it passes the name rules', async () => {
		const app = await getApp();
		const good = await oauthFlow(app, {
			sub: 'S-name-ok',
			email: uniqueEmail('nm'),
			name: 'Anne-Marie O’Brien',
		});
		const goodMe = await call(app, 'GET', '/api/user/me', {
			token: (await exchangeFor(good)).body.data.accessToken,
		});
		expect(goodMe.body.data.name).toBe('Anne-Marie O’Brien');

		const bad = await oauthFlow(app, {
			sub: 'S-name-bad',
			email: uniqueEmail('nm'),
			name: '<script>alert(1)</script>',
		});
		const badMe = await call(app, 'GET', '/api/user/me', {
			token: (await exchangeFor(bad)).body.data.accessToken,
		});
		expect(badMe.body.data.name).toBeNull();
	});
});

describe('oauth state — bound to the browser (login CSRF)', () => {
	it('/start sets an HttpOnly, SameSite=Lax state cookie scoped to /api/oauth', async () => {
		const app = await getApp();
		const { res, state, cookie } = await oauthStart(app);
		expect(cookie).toBe(`aham_oauth_state=${state}`);
		const header = res.headers.getSetCookie()[0] ?? '';
		expect(header).toMatch(/HttpOnly/i);
		expect(header).toMatch(/SameSite=Lax/i);
		expect(header).toMatch(/Path=\/api\/oauth/);
		expect(header).toMatch(/Max-Age=600/);
	});

	it('a callback without the state cookie is refused, even with a valid state', async () => {
		const app = await getApp();
		const r = await oauthFlow(
			app,
			{ email: uniqueEmail('csrf') },
			{ cookie: 'unrelated=1' },
		);
		expect(r.error).toBe('OAUTH_STATE_MISMATCH');
		expect(r.code).toBeNull();
	});

	it("a callback carrying another browser's state is refused (the attacker's state, the victim's cookie)", async () => {
		const app = await getApp();
		const victim = await oauthStart(app);
		const r = await oauthFlow(
			app,
			{ email: uniqueEmail('csrf') },
			{ cookie: victim.cookie },
		);
		expect(r.error).toBe('OAUTH_STATE_MISMATCH');
	});

	it('the callback clears the state cookie', async () => {
		const app = await getApp();
		const r = await oauthFlow(app, { email: uniqueEmail('clr') });
		expect(r.error).toBeNull();
		const cleared = r.setCookie.find((c) => c.startsWith('aham_oauth_state='));
		expect(cleared).toBeDefined();
		expect(cleared).toMatch(/Max-Age=0|Expires=Thu, 01 Jan 1970/i);
		// the path it was set with, or the browser keeps the old cookie
		expect(cleared).toMatch(/Path=\/api\/oauth(;|$)/);
		expect(cleared).not.toMatch(/Path=\/(;|$)/);
	});
});

describe('oauth PKCE (S256)', () => {
	it('sends an S256 challenge at /start and the matching verifier to the token endpoint', async () => {
		const app = await getApp();
		const spy = mockGoogleOAuth({ email: uniqueEmail('pkce') });
		try {
			const start = await oauthStart(app);
			const url = new URL(start.url);
			const challenge = url.searchParams.get('code_challenge');
			expect(url.searchParams.get('code_challenge_method')).toBe('S256');
			expect(challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);

			await oauthCallback(app, `code=fake&state=${start.state}`, {
				cookie: start.cookie,
			});
			const tokenCall = spy.mock.calls.find((c) =>
				String(c[0]).includes('oauth2.googleapis.com/token'),
			);
			const body = new URLSearchParams(
				String((tokenCall?.[1] as RequestInit | undefined)?.body ?? ''),
			);
			const verifier = body.get('code_verifier') ?? '';
			expect(verifier.length).toBeGreaterThanOrEqual(43);
			expect(createHash('sha256').update(verifier).digest('base64url')).toBe(
				challenge ?? '',
			);
		} finally {
			spy.mockRestore();
		}
	});
});

describe('oauth callback — provider error', () => {
	it('?error=access_denied (user cancelled) redirects to the client with an error', async () => {
		const app = await getApp();
		const start = await oauthStart(app);
		const res = await oauthCallback(
			app,
			`error=access_denied&state=${start.state}`,
			{ cookie: start.cookie },
		);
		expect(res.status).toBe(302);
		const loc = new URL(res.headers.get('location') ?? '');
		expect(`${loc.origin}`).toBe(new URL(config.url.client).origin);
		expect(loc.searchParams.get('error')).toBe('OAUTH_PROVIDER_ERROR');
		expect(loc.searchParams.get('code')).toBeNull();
	});

	it('a callback with a valid state but no code redirects with an error', async () => {
		const app = await getApp();
		const start = await oauthStart(app);
		const res = await oauthCallback(app, `state=${start.state}`, {
			cookie: start.cookie,
		});
		expect(res.status).toBe(302);
		expect(
			new URL(res.headers.get('location') ?? '').searchParams.get('error'),
		).toBe('OAUTH_PROVIDER_ERROR');
	});
});

describe('oauth exchange code — no stored tokens', () => {
	it('the cache holds only the session parameters, never a token', async () => {
		const app = await getApp();
		const r = await oauthFlow(app, { email: uniqueEmail('raw') });
		const rows = await pg()
			.select()
			.from(cache_entries)
			.where(like(cache_entries.key, 'oauth:exchange:%'));
		expect(rows).toHaveLength(1);
		const stored = JSON.parse(rows[0].value);
		expect(stored.accessToken).toBeUndefined();
		expect(stored.refreshToken).toBeUndefined();
		expect(Object.keys(stored)).toContain('userId');

		// no session exists until the code is exchanged
		const before = await pg()
			.select()
			.from(refresh_tokens)
			.where(eq(refresh_tokens.user_id, stored.userId));
		expect(before).toHaveLength(0);
		const ex = await exchange(app, r.code, r.exchangeCookie);
		expect(ex.status).toBe(200);
		const after = await pg()
			.select()
			.from(refresh_tokens)
			.where(eq(refresh_tokens.user_id, stored.userId));
		expect(after).toHaveLength(1);
	});

	it('an expired code is refused', async () => {
		const app = await getApp();
		const r = await oauthFlow(app, { email: uniqueEmail('late') });
		await pg()
			.update(cache_entries)
			.set({ expires_at: new Date(Date.now() - 1_000) })
			.where(like(cache_entries.key, 'oauth:exchange:%'));
		const ex = await exchange(app, r.code, r.exchangeCookie);
		expect(ex.status).toBe(401);
	});

	it('expired cache rows (unredeemed codes, abandoned states) are swept on the next write', async () => {
		const app = await getApp();
		await oauthFlow(app, { email: uniqueEmail('sweep') });
		for (let i = 0; i < 3; i++) await oauthStart(app);
		await pg()
			.update(cache_entries)
			.set({ expires_at: new Date(Date.now() - 1_000) });
		const stale = await pg().select().from(cache_entries);
		expect(stale.length).toBeGreaterThanOrEqual(4);

		await oauthStart(app); // any new state or code triggers a sweep
		const left = await pg()
			.select()
			.from(cache_entries)
			.where(lte(cache_entries.expires_at, new Date()));
		expect(left).toHaveLength(0);
	});
});

describe('oauth exchange code — bound to the browser (login CSRF)', () => {
	it('the callback sets an HttpOnly, SameSite=Lax exchange cookie scoped to /api/oauth/exchange', async () => {
		const app = await getApp();
		const r = await oauthFlow(app, { email: uniqueEmail('xck') });
		expect(r.exchangeCookie).toMatch(/^aham_oauth_exchange=.+/);
		const header =
			r.setCookie.find((c) => c.startsWith(`${r.exchangeCookie};`)) ?? '';
		expect(header).toMatch(/HttpOnly/i);
		expect(header).toMatch(/SameSite=Lax/i);
		expect(header).toMatch(/Path=\/api\/oauth\/exchange(;|$)/);
		expect(header).toMatch(/Max-Age=60(;|$)/);
		// AUTH_SERVICE_URL is http in tests
		expect(header).not.toMatch(/Secure/i);
	});

	it("a code from the attacker's own sign-in can't be redeemed in the victim's browser (no cookie)", async () => {
		const app = await getApp();
		const attacker = await oauthFlow(app, {
			sub: 'S-csrf-att',
			email: uniqueEmail('att'),
		});
		// the victim's browser lands on CLIENT_URL?code=<attacker code>
		const victim = await exchange(app, attacker.code);
		expect(victim.status).toBe(401);
		expect(victim.body.data).toBeUndefined();
		// …and the refusal doesn't burn the code for the browser it belongs to
		const own = await exchange(app, attacker.code, attacker.exchangeCookie);
		expect(own.status).toBe(200);
	});

	it("a code is refused with another browser's exchange cookie", async () => {
		const app = await getApp();
		const attacker = await oauthFlow(app, { email: uniqueEmail('att') });
		const victim = await oauthFlow(app, { email: uniqueEmail('vic') });
		const r = await exchange(app, attacker.code, victim.exchangeCookie);
		expect(r.status).toBe(401);
		// the victim's own code still works with the victim's cookie
		expect((await exchangeFor(victim)).status).toBe(200);
	});

	it('/exchange clears the exchange cookie with the path it was set with', async () => {
		const app = await getApp();
		const r = await oauthFlow(app, { email: uniqueEmail('xclr') });
		const ex = await exchangeFor(r);
		expect(ex.status).toBe(200);
		const cleared = ex.res.headers
			.getSetCookie()
			.find((c) => c.startsWith('aham_oauth_exchange='));
		expect(cleared).toMatch(/^aham_oauth_exchange=;/);
		expect(cleared).toMatch(/Max-Age=0/);
		expect(cleared).toMatch(/Path=\/api\/oauth\/exchange(;|$)/);
	});

	it('both cookies are Secure when AUTH_SERVICE_URL is https', async () => {
		const app = await getApp();
		const previous = process.env.AUTH_SERVICE_URL;
		process.env.AUTH_SERVICE_URL = 'https://auth.example.com';
		const spy = mockGoogleOAuth({ email: uniqueEmail('sec') });
		try {
			const start = await oauthStart(app);
			expect(start.res.headers.getSetCookie()[0]).toMatch(/;\s*Secure/i);
			const cb = await oauthCallback(app, `code=x&state=${start.state}`, {
				cookie: start.cookie,
			});
			const set = cb.headers.getSetCookie();
			expect(set.length).toBe(2);
			for (const c of set) expect(c).toMatch(/;\s*Secure/i);
		} finally {
			spy.mockRestore();
			if (previous === undefined) delete process.env.AUTH_SERVICE_URL;
			else process.env.AUTH_SERVICE_URL = previous;
		}
	});

	it('a password reset between the callback and the exchange ends that sign-in too', async () => {
		const app = await getApp();
		const s = await signup(app);
		const flow = await oauthFlow(app, { sub: 'S-reset', email: s.email });
		expect(flow.code).toBeTruthy();
		const { resetToken } = await requestPasswordReset(app, s.email);
		const reset = await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: resetToken, password: 'newpassword123' },
		});
		expect(reset.status).toBe(200);

		const ex = await exchangeFor(flow);
		expect(ex.status).toBe(401);
		const sessions = await pg()
			.select()
			.from(refresh_tokens)
			.where(eq(refresh_tokens.user_id, s.id));
		expect(sessions.every((t) => t.revoked_at !== null)).toBe(true);

		// a sign-in started after the reset is unaffected
		const after = await oauthFlow(app, { sub: 'S-reset', email: s.email });
		expect((await exchangeFor(after)).status).toBe(200);
	});
});

describe('cache sweep failure', () => {
	it('a failing sweep does not fail /start (housekeeping only)', async () => {
		const app = await getApp();
		const spy = spyOn(service$cache, 'sweep').mockRejectedValue(
			new Error('lock timeout'),
		);
		try {
			const start = await oauthStart(app);
			expect(start.res.status).toBe(200);
			expect(start.state.length).toBeGreaterThan(0);
			expect(spy).toHaveBeenCalled();
		} finally {
			spy.mockRestore();
		}
	});
});
