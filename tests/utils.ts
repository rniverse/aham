import { spyOn } from 'bun:test';
import { init } from '@app';
import { config } from '@config';
import { pg } from '@connections';
import {
	invites,
	refresh_tokens,
	users,
	verification_tokens,
} from '@db/schema';
import { eq, sql } from '@rniverse/connectors/drizzle';
import { postgres } from '@rniverse/connectors/postgres';
import { jose } from '@rniverse/utils/jose';
import { utils$token } from '@utils/token.util';

export type App = Awaited<ReturnType<typeof init>>;

// Build the app + open connections exactly once, shared across every test file
// (bun runs them in a single process).
let appPromise: Promise<App> | undefined;
export const getApp = (): Promise<App> => {
	appPromise ??= init();
	return appPromise;
};

const TABLES = [
	'users',
	'oauth_accounts',
	'refresh_tokens',
	'verification_tokens',
	'invites',
	'cache_entries',
];

export async function resetDb(): Promise<void> {
	await pg().execute(sql.raw(`TRUNCATE ${TABLES.join(', ')} CASCADE`));
}

// --- HTTP ------------------------------------------------------------------

type CallOpts = {
	body?: unknown;
	token?: string;
	headers?: Record<string, string>;
};

export type CallResult<T = any> = { res: Response; status: number; body: T };

export async function call<T = any>(
	app: App,
	method: string,
	path: string,
	opts: CallOpts = {},
): Promise<CallResult<T>> {
	const headers: Record<string, string> = { ...opts.headers };
	if (opts.body !== undefined) headers['content-type'] = 'application/json';
	if (opts.token) headers.authorization = `Bearer ${opts.token}`;

	const res = await app.handle(
		new Request(`http://localhost${path}`, {
			method,
			headers,
			body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
		}),
	);

	const text = await res.text();
	let body: unknown;
	try {
		body = text ? JSON.parse(text) : undefined;
	} catch {
		body = text;
	}
	return { res, status: res.status, body: body as T };
}

// --- flows ---------------------------------------------------------------

let seq = 0;
export const uniqueEmail = (label = 'user') =>
	`${label}-${Date.now().toString(36)}-${seq++}@example.com`;

/** POST /api/auth/invite, capturing the raw invite token it logs. */
export async function requestInvite(
	app: App,
	email: string,
	opts: { token?: string } = {},
) {
	const spy = spyOn(utils$token, 'random');
	try {
		const r = await call(app, 'POST', '/api/auth/invite', {
			body: { email },
			token: opts.token,
		});
		return {
			...r,
			inviteToken: spy.mock.results[0]?.value as string | undefined,
		};
	} finally {
		spy.mockRestore();
	}
}

/** POST /api/auth/password/forgot, capturing the raw reset token it logs. */
export async function requestPasswordReset(app: App, email: string) {
	const spy = spyOn(utils$token, 'random');
	try {
		const r = await call(app, 'POST', '/api/auth/password/forgot', {
			body: { email },
		});
		return {
			...r,
			resetToken: spy.mock.results[0]?.value as string | undefined,
		};
	} finally {
		spy.mockRestore();
	}
}

export type Session = {
	email: string;
	name: string;
	password: string;
	id: string; // the user id (JWT `sub`) — not the refresh-token row id
	accessToken: string;
	refreshToken: string;
};

/** Pull the `sub` (user id) claim out of an access token, no verification. */
export const jwtSub = (accessToken: string): string =>
	JSON.parse(Buffer.from(accessToken.split('.')[1], 'base64').toString('utf-8'))
		.sub;

/** Full invite -> signup flow; returns the issued session. */
export async function signup(
	app: App,
	over: Partial<Pick<Session, 'email' | 'name' | 'password'>> & {
		username?: string;
	} = {},
): Promise<Session> {
	const email = over.email ?? uniqueEmail();
	const name = over.name ?? 'Test User';
	const password = over.password ?? 'password123';

	const { inviteToken, status } = await requestInvite(app, email);
	if (!inviteToken) throw new Error(`invite failed (${status})`);

	const body: Record<string, unknown> = { token: inviteToken, name, password };
	if (over.username) body.username = over.username;

	const { body: res, status: s } = await call(app, 'POST', '/api/auth/signup', {
		body,
	});
	if (s !== 200) {
		throw new Error(`signup failed (${s}): ${JSON.stringify(res)}`);
	}
	const data = res.data as { accessToken: string; refreshToken: string };
	return {
		email,
		name,
		password,
		id: jwtSub(data.accessToken),
		accessToken: data.accessToken,
		refreshToken: data.refreshToken,
	};
}

// --- oauth -------------------------------------------------------------

/** Spy global fetch to answer Google's token + userinfo endpoints. */
export function mockGoogleOAuth(profile: {
	sub?: string;
	email: string;
	email_verified?: boolean;
	name?: string;
}) {
	return spyOn(globalThis, 'fetch').mockImplementation((async (input: any) => {
		const url: string =
			typeof input === 'string'
				? input
				: input instanceof URL
					? input.href
					: input.url;

		if (url.includes('oauth2.googleapis.com/token')) {
			return Response.json({
				access_token: 'mock-provider-token',
				token_type: 'Bearer',
			});
		}
		if (url.includes('/oauth2/v3/userinfo')) {
			return Response.json({
				sub: profile.sub ?? 'google-sub-1',
				email: profile.email,
				email_verified: profile.email_verified ?? true,
				name: profile.name ?? 'Google User',
				picture: 'https://example.com/avatar.png',
			});
		}
		throw new Error(`unexpected fetch(${url}) in test`);
	}) as typeof fetch);
}

export const stateFromUrl = (url: string | null) =>
	new URL(url ?? '').searchParams.get('state') ?? '';

/** The `name=value` pair of the OAuth state cookie a /start response set. */
export const stateCookie = (res: Response): string =>
	res.headers
		.getSetCookie()
		.map((c) => c.split(';')[0])
		.find((c) => c.startsWith('aham_oauth_state=')) ?? '';

/** The `name=value` pair of the exchange cookie a callback response set. */
export const exchangeCookie = (res: Response): string =>
	res.headers
		.getSetCookie()
		.map((c) => c.split(';')[0])
		.find((c) => c.startsWith('aham_oauth_exchange=') && !c.endsWith('=')) ??
	'';

/**
 * POST /api/oauth/exchange the way the client does: with the browser's
 * cookies (`cookie`, the `aham_oauth_exchange` pair; omit to send none).
 */
export function exchange(app: App, code: string | null, cookie?: string) {
	return call(app, 'POST', '/api/oauth/exchange', {
		body: { code },
		headers: cookie ? { cookie } : {},
	});
}

/** GET /start; returns the provider URL, its state and the state cookie. */
export async function oauthStart(app: App, provider = 'google', query = '') {
	const res = await app.handle(
		new Request(`http://localhost/api/oauth/${provider}/start${query}`),
	);
	const { data } = (await res.json()) as { data: { redirect: string } };
	return {
		res,
		url: data.redirect,
		state: stateFromUrl(data.redirect),
		cookie: stateCookie(res),
	};
}

/** GET /callback with the given query string and (state) cookie. */
export function oauthCallback(
	app: App,
	query: string,
	opts: { provider?: string; cookie?: string } = {},
) {
	const headers: Record<string, string> = {};
	if (opts.cookie) headers.cookie = opts.cookie;
	return app.handle(
		new Request(
			`http://localhost/api/oauth/${opts.provider ?? 'google'}/callback?${query}`,
			{ headers },
		),
	);
}

/**
 * Run the whole start -> callback OAuth dance with a stubbed provider fetch,
 * restoring the stub immediately after. Returns the parsed callback redirect.
 */
export async function oauthFlow(
	app: App,
	profile: {
		sub?: string;
		email: string;
		email_verified?: boolean;
		name?: string;
	},
	opts: {
		provider?: string;
		failAt?: 'token' | 'userinfo';
		/** Send this cookie at the callback instead of the one /start set. */
		cookie?: string;
	} = {},
) {
	const provider = opts.provider ?? 'google';
	const spy = opts.failAt
		? mockGoogleOAuthFailure(opts.failAt)
		: mockGoogleOAuth(profile);
	try {
		const start = await oauthStart(app, provider);
		const state = start.state;
		const cb = await oauthCallback(app, `code=fake&state=${state}`, {
			provider,
			cookie: opts.cookie ?? start.cookie,
		});
		const loc = new URL(cb.headers.get('location') ?? 'http://placeholder');
		return {
			status: cb.status,
			state,
			cookie: start.cookie,
			/** The exchange cookie the callback set (send it to /exchange). */
			exchangeCookie: exchangeCookie(cb),
			setCookie: cb.headers.getSetCookie(),
			location: cb.headers.get('location'),
			code: loc.searchParams.get('code'),
			error: loc.searchParams.get('error'),
		};
	} finally {
		spy.mockRestore();
	}
}

/** A Google-OAuth fetch stub that fails at the token or userinfo step. */
export function mockGoogleOAuthFailure(failAt: 'token' | 'userinfo') {
	return spyOn(globalThis, 'fetch').mockImplementation((async (input: any) => {
		const url: string =
			typeof input === 'string'
				? input
				: input instanceof URL
					? input.href
					: input.url;

		if (url.includes('oauth2.googleapis.com/token')) {
			if (failAt === 'token') return new Response('nope', { status: 500 });
			return Response.json({ access_token: 'mock-provider-token' });
		}
		if (url.includes('/oauth2/v3/userinfo')) {
			return new Response('nope', { status: 500 });
		}
		throw new Error(`unexpected fetch(${url}) in test`);
	}) as typeof fetch);
}

// --- direct-DB helpers (for cases that can't be produced through the API) ---

/** Force a pending invite to look expired. */
export async function expireInvite(email: string): Promise<void> {
	await pg()
		.update(invites)
		.set({ expires_at: new Date(Date.now() - 60_000) })
		.where(eq(invites.email, email));
}

/** Force a refresh token to look expired. */
export async function expireRefreshToken(rawToken: string): Promise<void> {
	const hash = await utils$token.digest(rawToken);
	await pg()
		.update(refresh_tokens)
		.set({ expires_at: new Date(Date.now() - 60_000) })
		.where(eq(refresh_tokens.token_hash, hash));
}

/**
 * Make a rotated refresh token look rotated a minute ago — past the grace
 * window in which presenting it again is taken for a concurrent refresh.
 */
export async function ageRotation(rawToken: string): Promise<void> {
	const hash = await utils$token.digest(rawToken);
	await pg()
		.update(refresh_tokens)
		.set({ revoked_at: new Date(Date.now() - 60_000) })
		.where(eq(refresh_tokens.token_hash, hash));
}

/** Force a verification token to look expired. */
export async function expireVerificationToken(rawToken: string): Promise<void> {
	const hash = await utils$token.digest(rawToken);
	await pg()
		.update(verification_tokens)
		.set({ expires_at: new Date(Date.now() - 60_000) })
		.where(eq(verification_tokens.token_hash, hash));
}

export async function deleteUser(id: string): Promise<void> {
	await pg().delete(users).where(eq(users.id, id));
}

/** Insert a user directly (e.g. an OAuth-only account with no password). */
export async function insertUser(over: {
	email: string;
	hash?: string | null;
	name?: string | null;
	emailVerified?: boolean;
}): Promise<{ id: string; email: string }> {
	const { ulid } = await import('@rniverse/utils/id');
	const id = ulid.generate();
	const now = new Date();
	await pg()
		.insert(users)
		.values({
			id,
			email: over.email,
			name: over.name ?? null,
			hash: over.hash ?? null,
			email_verified_at: over.emailVerified === false ? null : now,
			created_at: now,
			updated_at: now,
		});
	return { id, email: over.email };
}

/** Mint an access token that expired a minute ago (same key/issuer/kid). */
export async function expiredAccessToken(claims: {
	sub: string;
	email: string;
	fid: string;
}): Promise<string> {
	const key = await jose.importPKCS8(config.jwt.key.private, 'RS256');
	const past = Math.floor(Date.now() / 1000) - 60;
	return new jose.SignJWT(claims)
		.setProtectedHeader({ alg: 'RS256', kid: config.jwt.key.id })
		.setIssuedAt(past - 900)
		.setIssuer(config.url.auth)
		.setExpirationTime(past)
		.sign(key);
}

/**
 * Lock one refresh-token row from a separate connection, the way a slow
 * concurrent request would. Writes to that row wait until `release()`.
 * `waiters(n)` resolves once n other statements are blocked on the lock.
 */
export async function holdRefreshToken(rawToken: string) {
	const hash = await utils$token.digest(rawToken);
	const sql = postgres(config.database.url, { max: 1, onnotice: () => {} });
	let release = () => {};
	const released = new Promise<void>((resolve) => {
		release = resolve;
	});
	let locked = () => {};
	const isLocked = new Promise<void>((resolve) => {
		locked = resolve;
	});
	const done = sql.begin(async (tx) => {
		await tx`SELECT 1 FROM refresh_tokens WHERE token_hash = ${hash} FOR UPDATE`;
		locked();
		await released;
	});
	await isLocked;

	const watcher = postgres(config.database.url, { max: 1, onnotice: () => {} });
	const waiters = async (count: number, timeoutMs = 5_000) => {
		const deadline = Date.now() + timeoutMs;
		while (Date.now() < deadline) {
			const [row] = await watcher`
				SELECT count(*)::int AS n FROM pg_stat_activity
				WHERE wait_event_type = 'Lock' AND datname = current_database()`;
			if ((row?.n ?? 0) >= count) return;
			await Bun.sleep(10);
		}
		throw new Error(`holdRefreshToken: ${count} waiters never showed up`);
	};

	return {
		waiters,
		release: async () => {
			release();
			await done;
			await sql.end();
			await watcher.end();
		},
	};
}
