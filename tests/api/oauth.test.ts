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
import { oauth$base } from '@services/oauth/base.service';
import { service$session } from '@services/session.service';
import { utils$token } from '@utils/token.util';
import {
	call,
	exchange,
	forgedKey,
	getApp,
	holdRefreshToken,
	insertUser,
	jwtSub,
	mockGoogleOAuth,
	oauthCallback,
	oauthFlow,
	oauthStart,
	requestPasswordReset,
	signup,
	uniqueEmail,
} from '../utils';

describe('GET /api/oauth/:provider/start', () => {
	it('returns a google auth url with the expected query params', async () => {
		const app = await getApp();
		const start = await oauthStart(app);
		expect(start.res.status).toBe(200);

		const url = new URL(start.url);
		expect(url.origin).toBe('https://accounts.google.com');
		expect(url.searchParams.get('response_type')).toBe('code');
		expect(url.searchParams.get('scope')).toContain('email');
		expect(start.state.length).toBeGreaterThan(0);
		expect(start.nonce.length).toBeGreaterThan(0);
	});

	it('callback redirects to the custom ?redirect= url when provided', async () => {
		const app = await getApp();
		const email = uniqueEmail('redir');
		// An allowed origin (the client app's, by default) with its own path.
		const custom = `${new URL(config.url.client).origin}/after-sign-in`;
		const spy = mockGoogleOAuth({ email });
		try {
			const start = await oauthStart(app, { redirect: custom });
			const cb = await oauthCallback(
				app,
				`code=${start.nonce}&state=${start.state}`,
			);
			const loc = new URL(cb.headers.get('location') ?? '');
			expect(`${loc.origin}${loc.pathname}`).toBe(custom);
			expect(loc.searchParams.get('code')).toBeTruthy();
		} finally {
			spy.mockRestore();
		}
	});

	it('404 for an unknown provider', async () => {
		const app = await getApp();
		const start = await oauthStart(app, { provider: 'github' });
		expect(start.res.status).toBe(404);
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

		const ex = await exchange(app, flow.code, flow.verifier);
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
		const { challenge } = utils$token.pkce();
		const res = await app.handle(
			new Request(
				`http://localhost/api/oauth/google/start?code_challenge=${challenge}&redirect=${encodeURIComponent('https://evil.example/steal')}`,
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
		const { state, error } = await oauthFlow(app, {
			email: uniqueEmail('gg'),
		});
		expect(error).toBeNull();

		// ...replaying it now fails the state check (before any provider call)
		const replay = await oauthCallback(app, `code=fake&state=${state}`);
		expect(
			new URL(replay.headers.get('location') ?? '').searchParams.get('error'),
		).toBe('OAUTH_STATE_MISMATCH');
	});

	it('redirects with ?error=OAUTH_TOKEN_EXCHANGE_FAILED when the token call fails', async () => {
		const app = await getApp();
		const { status, error } = await oauthFlow(
			app,
			{ email: uniqueEmail('gg') },
			{ failToken: true },
		);
		expect(status).toBe(302);
		expect(error).toBe('OAUTH_TOKEN_EXCHANGE_FAILED');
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
			body: { code: 'never-issued', code_verifier: 'v'.repeat(43) },
		});
		expect(status).toBe(401);
	});

	it('the one-time code cannot be exchanged twice', async () => {
		const app = await getApp();
		const flow = await oauthFlow(app, { email: uniqueEmail('gg') });
		const first = await exchange(app, flow.code, flow.verifier);
		expect(first.status).toBe(200);
		const second = await exchange(app, flow.code, flow.verifier);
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

/** Exchange a flow's code as the client that started it. */
const exchangeFor = async (flow: { code: string | null; verifier: string }) =>
	exchange(await getApp(), flow.code, flow.verifier);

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
					oauthCallback(app, `code=${s.nonce}&state=${s.state}`),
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

			await oauthCallback(app, `code=${start.nonce}&state=${start.state}`);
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
	const errorOf = (res: Response) =>
		new URL(res.headers.get('location') ?? '').searchParams.get('error');

	it('?error=access_denied (user cancelled) → OAUTH_CANCELLED', async () => {
		const app = await getApp();
		const start = await oauthStart(app);
		const res = await oauthCallback(
			app,
			`error=access_denied&state=${start.state}`,
		);
		expect(res.status).toBe(302);
		const loc = new URL(res.headers.get('location') ?? '');
		expect(loc.origin).toBe(new URL(config.url.client).origin);
		expect(errorOf(res)).toBe('OAUTH_CANCELLED');
		expect(loc.searchParams.get('code')).toBeNull();
	});

	it('any other provider error → OAUTH_PROVIDER_ERROR', async () => {
		const app = await getApp();
		const start = await oauthStart(app);
		const res = await oauthCallback(
			app,
			`error=server_error&state=${start.state}`,
		);
		expect(errorOf(res)).toBe('OAUTH_PROVIDER_ERROR');
	});

	it('a callback with a valid state but no code redirects with an error', async () => {
		const app = await getApp();
		const start = await oauthStart(app);
		const res = await oauthCallback(app, `state=${start.state}`);
		expect(res.status).toBe(302);
		expect(errorOf(res)).toBe('OAUTH_PROVIDER_ERROR');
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
		const ex = await exchange(app, r.code, r.verifier);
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
		const ex = await exchange(app, r.code, r.verifier);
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

describe('oauth client PKCE — the code belongs to who started the flow', () => {
	const startURL = (query: string) =>
		`http://localhost/api/oauth/google/start?${query}`;

	for (const [label, query] of [
		['no code_challenge', ''],
		[
			'method=plain',
			`code_challenge=${'a'.repeat(43)}&code_challenge_method=plain`,
		],
		['a short challenge', 'code_challenge=abc'],
	]) {
		it(`start: 422 for ${label}`, async () => {
			const app = await getApp();
			const res = await app.handle(new Request(startURL(query)));
			expect(res.status).toBe(422);
		});
	}

	it("a code from the attacker's sign-in can't be redeemed by a victim's verifier, and stays usable", async () => {
		const app = await getApp();
		const attacker = await oauthFlow(app, {
			sub: 'S-csrf-att',
			email: uniqueEmail('att'),
		});
		const victim = await oauthStart(app);
		const refused = await exchange(app, attacker.code, victim.verifier);
		expect(refused.status).toBe(401);
		expect(refused.body.data).toBeUndefined();
		expect((await exchangeFor(attacker)).status).toBe(200);
	});

	it('exchange needs no cookie and sets none', async () => {
		const app = await getApp();
		const flow = await oauthFlow(app, { email: uniqueEmail('nocookie') });
		const ex = await exchangeFor(flow);
		expect(ex.status).toBe(200);
		expect(ex.res.headers.getSetCookie()).toEqual([]);
	});

	it('422 without code_verifier, or with a short one', async () => {
		const app = await getApp();
		for (const body of [{ code: 'x' }, { code: 'x', code_verifier: 'short' }]) {
			const r = await call(app, 'POST', '/api/oauth/exchange', { body });
			expect(r.status).toBe(422);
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

describe('oauth exchange code — reuse revokes what it issued', () => {
	const refresh = async (refreshToken: string) =>
		call(await getApp(), 'POST', '/api/session/refresh', {
			body: { refreshToken },
		});

	it('a replay kills the session, even after it rotated', async () => {
		const app = await getApp();
		const flow = await oauthFlow(app, { email: uniqueEmail('replay') });
		const first = await exchangeFor(flow);
		const rotated = await refresh(first.body.data.refreshToken);
		expect(rotated.status).toBe(200);

		expect((await exchangeFor(flow)).status).toBe(401);

		expect((await refresh(rotated.body.data.refreshToken)).status).toBe(401);
		const strict = await call(app, 'POST', '/api/user/change/username', {
			token: rotated.body.data.accessToken,
			body: { username: 'after_replay' },
		});
		expect(strict.status).toBe(401);
	});

	it('a replay without the verifier signs nobody out', async () => {
		const app = await getApp();
		const flow = await oauthFlow(app, { email: uniqueEmail('leak') });
		const first = await exchangeFor(flow);
		const leaked = await exchange(app, flow.code, utils$token.pkce().verifier);
		expect(leaked.status).toBe(401);
		expect((await refresh(first.body.data.refreshToken)).status).toBe(200);
	});

	it('two exchanges at once: one session is issued, then revoked', async () => {
		const app = await getApp();
		const flow = await oauthFlow(app, { email: uniqueEmail('race') });
		const results = await Promise.all([exchangeFor(flow), exchangeFor(flow)]);
		expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
		const winner = results.find((r) => r.status === 200);
		expect((await refresh(winner?.body.data.refreshToken)).status).toBe(401);
	});
});

describe('oauth id_token verification', () => {
	const now = () => Math.floor(Date.now() / 1000);
	const cases: [string, () => Parameters<typeof oauthFlow>[2]][] = [
		[
			'signed by another key',
			() => ({ idToken: { key: forgedKey.privateKey } }),
		],
		[
			'wrong issuer',
			() => ({ idToken: { claims: { iss: 'https://evil.example' } } }),
		],
		[
			'wrong audience',
			() => ({ idToken: { claims: { aud: 'other-client' } } }),
		],
		['expired', () => ({ idToken: { expiresAt: now() - 120 } })],
		['wrong nonce', () => ({ idToken: { claims: { nonce: 'replayed' } } })],
		['no nonce', () => ({ idToken: { claims: { nonce: undefined } } })],
		['empty sub', () => ({ idToken: { claims: { sub: '' } } })],
		[
			'for another authorized party',
			() => ({ idToken: { claims: { azp: 'other-client' } } }),
		],
	];

	for (const [label, opts] of cases) {
		it(`refuses a token that is ${label}, writing nothing`, async () => {
			const app = await getApp();
			const email = uniqueEmail('idt');
			const flow = await oauthFlow(app, { email }, opts());
			expect(flow.error).toBe('OAUTH_ID_TOKEN_INVALID');
			expect(flow.code).toBeNull();
			const rows = await pg()
				.select()
				.from(users)
				.where(eq(users.email, email));
			expect(rows).toHaveLength(0);
		});
	}

	it('unreachable provider keys are not reported as a bad token', async () => {
		const provider = oauth$base.create({
			url: {
				authorize: 'https://idp.example/auth',
				token: 'https://idp.example/token',
				jwks: 'https://idp.example/certs',
				redirect: 'http://localhost/cb',
			},
			issuers: ['https://idp.example'],
			client: { id: 'id', secret: 'secret' },
			scope: 'openid',
			mapper: {
				profile: () => ({
					providerAccountId: '1',
					email: '',
					emailVerified: false,
				}),
			},
		});
		const header = Buffer.from('{"alg":"RS256","kid":"k"}').toString(
			'base64url',
		);
		const spy = spyOn(globalThis, 'fetch').mockImplementation((async (
			input: any,
		) =>
			String(input).endsWith('/token')
				? Response.json({ id_token: `${header}.e30.c2ln` })
				: new Response('down', { status: 500 })) as typeof fetch);
		try {
			await expect(
				provider.callback({ code: 'c', verifier: 'v', nonce: 'n' }),
			).rejects.toMatchObject({ key: 'OAUTH_TOKEN_EXCHANGE_FAILED' });
		} finally {
			spy.mockRestore();
		}
	});
});

describe('oauth exchange — races with a revoke', () => {
	const refresh = async (refreshToken: string) =>
		call(await getApp(), 'POST', '/api/session/refresh', {
			body: { refreshToken },
		});

	it('a password reset during the exchange still ends that session', async () => {
		const app = await getApp();
		const s = await signup(app);
		const flow = await oauthFlow(app, { email: s.email });
		const { resetToken } = await requestPasswordReset(app, s.email);
		// start the reset while the exchange is between its check and its insert
		let reset: ReturnType<typeof call> | undefined;
		const real = service$session.revokedSince;
		const spy = spyOn(service$session, 'revokedSince').mockImplementation(
			async (...args) => {
				const revoked = await real(...args);
				reset = call(app, 'POST', '/api/auth/password/reset', {
					body: { token: resetToken, password: 'newpassword123' },
				});
				await Bun.sleep(300);
				return revoked;
			},
		);
		try {
			const ex = await exchangeFor(flow);
			expect((await reset)?.status).toBe(200);
			expect(ex.status).toBe(200);
			expect((await refresh(ex.body.data.refreshToken)).status).toBe(401);
		} finally {
			spy.mockRestore();
		}
	});

	it('a signin with the old password cannot outlive a reset', async () => {
		const app = await getApp();
		const s = await signup(app);
		const { resetToken } = await requestPasswordReset(app, s.email);
		// land the reset after the password was verified, before the lock
		const real = service$session.lock;
		const spy = spyOn(service$session, 'lock').mockImplementation(
			async (...args) => {
				spy.mockRestore();
				const reset = await call(app, 'POST', '/api/auth/password/reset', {
					body: { token: resetToken, password: 'newpassword123' },
				});
				expect(reset.status).toBe(200);
				return real(...args);
			},
		);
		const signin = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: s.password },
		});
		expect(signin.status).toBe(401);
	});

	it('a code replay during a refresh also revokes the rotated token', async () => {
		const app = await getApp();
		const flow = await oauthFlow(app, { email: uniqueEmail('rot') });
		const first = await exchangeFor(flow);
		const token = first.body.data.refreshToken;

		const hold = await holdRefreshToken(token);
		const rotating = refresh(token);
		let replay: ReturnType<typeof exchangeFor>;
		try {
			await hold.waiters(1);
			replay = exchangeFor(flow);
			await hold.waiters(2);
		} finally {
			await hold.release();
		}
		const [rotated, replayed] = await Promise.all([rotating, replay]);

		expect(rotated.status).toBe(200);
		expect(replayed.status).toBe(401);
		expect((await refresh(rotated.body.data.refreshToken)).status).toBe(401);
	});
});
