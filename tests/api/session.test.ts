import { describe, expect, it } from 'bun:test';
import { pg } from '@connections';
import { refresh_tokens } from '@db/schema';
import { enum$error } from '@enums/errors.enum';
import { eq } from '@rniverse/connectors/drizzle';
import { utils$token } from '@utils/token.util';
import {
	type App,
	ageRotation,
	call,
	expireRefreshToken,
	getApp,
	holdRefreshToken,
	signup,
} from '../utils';

/** A token pair is live: it refreshes and passes a strict route. */
async function expectWorking(
	app: App,
	tokens: { accessToken: string; refreshToken: string } | undefined,
) {
	if (!tokens) throw new Error('no tokens');
	// strict guard (blocklist checked); 404 = got past it, no invite to revoke
	const strict = await call(app, 'POST', '/api/auth/invite/revoke', {
		token: tokens.accessToken,
		body: { email: 'nobody@example.com' },
	});
	expect(strict.status).toBe(404);
	const next = await call(app, 'POST', '/api/session/refresh', {
		body: { refreshToken: tokens.refreshToken },
	});
	expect(next.status).toBe(200);
}

describe('POST /api/session/refresh', () => {
	it('rotates the token pair', async () => {
		const app = await getApp();
		const s = await signup(app);

		const { status, body } = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		expect(status).toBe(200);
		expect(typeof body.data.accessToken).toBe('string');
		expect(typeof body.data.refreshToken).toBe('string');
		expect(body.data.refreshToken).not.toBe(s.refreshToken);
		expect(body.data.id).toBeUndefined();
	});

	it('two concurrent refreshes with one token: only one succeeds', async () => {
		const app = await getApp();
		const s = await signup(app);
		const refresh = () =>
			call(app, 'POST', '/api/session/refresh', {
				body: { refreshToken: s.refreshToken },
			});
		const results = await Promise.all([refresh(), refresh(), refresh()]);
		const ok = results.filter((r) => r.status === 200);
		expect(ok).toHaveLength(1);
		await expectWorking(app, ok[0].body.data); // the losers didn't log it out
	});

	it('two refreshes that both read the token before either writes: only one succeeds', async () => {
		const app = await getApp();
		const s = await signup(app);
		const refresh = () =>
			call(app, 'POST', '/api/session/refresh', {
				body: { refreshToken: s.refreshToken },
			});

		// Hold the row so both requests get past their reads and wait on the
		// write, the interleaving a real race produces.
		const hold = await holdRefreshToken(s.refreshToken);
		const pending = Promise.all([refresh(), refresh()]);
		await hold.waiters(2);
		await hold.release();
		const results = await pending;

		expect(results.map((r) => r.status).sort()).toEqual([200, 401]);
		// The loser found the token just rotated: a 401 for it, but the
		// winner's new pair must still work (no family kill).
		const winner = results.find((r) => r.status === 200);
		await expectWorking(app, winner?.body.data);
	});

	it('presenting a token again right after it rotated keeps the session alive', async () => {
		const app = await getApp();
		const s = await signup(app);
		const first = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		const again = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		expect(again.status).toBe(401); // never a second pair...
		await expectWorking(app, first.body.data); // ...but no family kill
	});

	it('the same client presenting it again within the grace window keeps the session', async () => {
		const app = await getApp();
		const s = await signup(app);
		const tab = { 'user-agent': 'Browser/1.0 (tab A)' };
		const first = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
			headers: tab,
		});
		expect(first.status).toBe(200);
		const again = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
			headers: tab,
		});
		expect(again.status).toBe(401);
		await expectWorking(app, first.body.data);
	});

	it('a thief who refreshed first is cut off when the real client presents the token within the grace window', async () => {
		const app = await getApp();
		const s = await signup(app);
		// the stolen copy wins the race
		const thief = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
			headers: { 'user-agent': 'curl/8.0' },
		});
		expect(thief.status).toBe(200);
		// the real client, seconds later, from its own browser
		const legit = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
			headers: { 'user-agent': 'Browser/1.0' },
		});
		expect(legit.status).toBe(401);

		// family killed: the thief's pair neither refreshes nor passes strict
		const next = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: thief.body.data.refreshToken },
			headers: { 'user-agent': 'curl/8.0' },
		});
		expect(next.status).toBe(401);
		const strict = await call(app, 'POST', '/api/auth/invite/revoke', {
			token: thief.body.data.accessToken,
			body: { email: 'nobody@example.com' },
		});
		expect(strict.status).toBe(401);
		const live = await pg()
			.select()
			.from(refresh_tokens)
			.where(eq(refresh_tokens.user_id, s.id));
		expect(live.filter((t) => t.revoked_at === null)).toHaveLength(0);
	});

	it('revokes the whole family when a rotated token is replayed', async () => {
		const app = await getApp();
		const s = await signup(app);

		const first = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		expect(first.status).toBe(200);

		// replay the original (now-rotated) token, past the grace window
		await ageRotation(s.refreshToken);
		const replay = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		expect(replay.status).toBe(401);
		expect(replay.body.error.code).toBe(enum$error.codes.INVALID_TOKEN);

		// the legit descendant token is now dead too
		const descendant = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: first.body.data.refreshToken },
		});
		expect(descendant.status).toBe(401);
	});

	it('401 on an unknown refresh token', async () => {
		const app = await getApp();
		const { status, body } = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: 'does-not-exist' },
		});
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.INVALID_TOKEN);
	});

	it('401 on an expired refresh token', async () => {
		const app = await getApp();
		const s = await signup(app);
		await expireRefreshToken(s.refreshToken);

		const { status, body } = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.INVALID_TOKEN);
	});

	it('422 when refreshToken is missing', async () => {
		const app = await getApp();
		const { status } = await call(app, 'POST', '/api/session/refresh', {
			body: {},
		});
		expect(status).toBe(422);
	});

	it('a fresh signin after a family kill produces a working session', async () => {
		const app = await getApp();
		const s = await signup(app);
		await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		await ageRotation(s.refreshToken);
		await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		}); // reuse -> old family blocklisted

		const signin = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: s.password },
		});
		expect(signin.status).toBe(200);
		const refreshed = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: signin.body.data.refreshToken },
		});
		expect(refreshed.status).toBe(200); // new family, not blocklisted
	});
});

describe('POST /api/session/revoke', () => {
	it('logout also stops the access token on strict routes', async () => {
		const app = await getApp();
		const s = await signup(app);
		await call(app, 'POST', '/api/session/revoke', {
			body: { refreshToken: s.refreshToken },
		});
		const strict = await call(app, 'POST', '/api/auth/password/change', {
			token: s.accessToken,
			body: { current: s.password, next: 'after-logout-1' },
		});
		expect(strict.status).toBe(401);
		expect(strict.body.error.code).toBe(enum$error.codes.INVALID_TOKEN);

		// another session of the same user is untouched
		const other = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: s.password },
		});
		await expectWorking(app, other.body.data);
	});

	it('revoking an already-revoked token leaves its revoked_at as it was', async () => {
		const app = await getApp();
		const s = await signup(app);
		await call(app, 'POST', '/api/session/revoke', {
			body: { refreshToken: s.refreshToken },
		});
		const hash = await utils$token.digest(s.refreshToken);
		const read = async () =>
			(
				await pg()
					.select()
					.from(refresh_tokens)
					.where(eq(refresh_tokens.token_hash, hash))
			)[0]?.revoked_at?.getTime();
		const before = await read();
		await Bun.sleep(5);
		await call(app, 'POST', '/api/session/revoke', {
			body: { refreshToken: s.refreshToken },
		});
		expect(await read()).toBe(before);
	});

	it('revokes a refresh token', async () => {
		const app = await getApp();
		const s = await signup(app);

		const { status, body } = await call(app, 'POST', '/api/session/revoke', {
			body: { refreshToken: s.refreshToken },
		});
		expect(status).toBe(200);
		expect(body.ok).toBe(true);

		const reuse = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		expect(reuse.status).toBe(401);
	});

	it('is a no-op (still ok) for an unknown token', async () => {
		const app = await getApp();
		const { status } = await call(app, 'POST', '/api/session/revoke', {
			body: { refreshToken: 'whatever' },
		});
		expect(status).toBe(200);
	});

	it('is idempotent — revoking twice still returns ok', async () => {
		const app = await getApp();
		const s = await signup(app);
		await call(app, 'POST', '/api/session/revoke', {
			body: { refreshToken: s.refreshToken },
		});
		const second = await call(app, 'POST', '/api/session/revoke', {
			body: { refreshToken: s.refreshToken },
		});
		expect(second.status).toBe(200);
	});

	it('422 when refreshToken is missing', async () => {
		const app = await getApp();
		const { status } = await call(app, 'POST', '/api/session/revoke', {
			body: {},
		});
		expect(status).toBe(422);
	});
});
