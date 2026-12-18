import { describe, expect, it, type Mock, spyOn } from 'bun:test';
import { pg } from '@connections';
import { invites, users, verification_tokens } from '@db/schema';
import { enum$error } from '@enums/errors.enum';
import { and, eq } from '@rniverse/connectors/drizzle';
import { password as utils$password } from '@rniverse/utils/password';
import { service$notify, service$user } from '@services';
import { dummyHash } from '@services/auth.service';
import {
	call,
	expireInvite,
	expireVerificationToken,
	getApp,
	insertUser,
	requestInvite,
	requestPasswordReset,
	signup,
	uniqueEmail,
} from '../utils';

/** How many emails the (mocked, see tests/setup.ts) notify client has sent. */
const sendCalls = () =>
	(service$notify.send as unknown as { mock: { calls: unknown[] } }).mock.calls
		.length;

describe('POST /api/auth/invite', () => {
	it('creates a pending invite and returns the email + expiry', async () => {
		const app = await getApp();
		const email = uniqueEmail();

		const { status, body } = await call(app, 'POST', '/api/auth/invite', {
			body: { email },
		});
		expect(status).toBe(200);
		expect(body.ok).toBe(true);
		expect(body.data.email).toBe(email);
		expect(typeof body.data.expiresAt).toBe('string');

		const [row] = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, email));
		expect(row.status).toBe('pending');
		expect(row.invited_by).toBeNull();
	});

	it('lowercases the email', async () => {
		const app = await getApp();
		const { body } = await call(app, 'POST', '/api/auth/invite', {
			body: { email: 'MixedCase@Example.COM' },
		});
		expect(body.data.email).toBe('mixedcase@example.com');
	});

	it('a second invite while one is pending answers 200 but creates and sends nothing', async () => {
		const app = await getApp();
		const email = uniqueEmail();
		await call(app, 'POST', '/api/auth/invite', { body: { email } });
		const sends = sendCalls();

		const { status, body } = await call(app, 'POST', '/api/auth/invite', {
			body: { email },
		});
		// a 409 here (but 200 for a registered address) told the two apart
		expect(status).toBe(200);
		expect(body.data.email).toBe(email);
		expect(typeof body.data.expiresAt).toBe('string');
		expect(sendCalls()).toBe(sends);
		const rows = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, email));
		expect(rows).toHaveLength(1);
	});

	it('asking twice answers the same for an unknown and a registered address', async () => {
		const app = await getApp();
		const s = await signup(app);
		const twice = async (email: string) => {
			const a = await call(app, 'POST', '/api/auth/invite', {
				body: { email },
			});
			const b = await call(app, 'POST', '/api/auth/invite', {
				body: { email },
			});
			return [a.status, b.status, Object.keys(b.body.data ?? {}).sort()];
		};
		expect(await twice(uniqueEmail('probe'))).toEqual(await twice(s.email));
	});

	it('answers a registered email like any other, without inviting it', async () => {
		const app = await getApp();
		const s = await signup(app);
		const sends = sendCalls();

		const { status, body } = await call(app, 'POST', '/api/auth/invite', {
			body: { email: s.email },
		});
		// same shape as a real invite: the route can't be used to probe for accounts
		expect(status).toBe(200);
		expect(body.data.email).toBe(s.email);
		expect(typeof body.data.expiresAt).toBe('string');

		const pending = await pg()
			.select()
			.from(invites)
			.where(and(eq(invites.email, s.email), eq(invites.status, 'pending')));
		expect(pending).toHaveLength(0);
		expect(sendCalls()).toBe(sends); // no email to the account holder
	});

	it('attributes the invite to the caller when a valid token is sent', async () => {
		const app = await getApp();
		const inviter = await signup(app);
		const email = uniqueEmail();

		await call(app, 'POST', '/api/auth/invite', {
			body: { email },
			token: inviter.accessToken,
		});

		const [row] = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, email));
		expect(row.invited_by).toBe(inviter.id);
	});

	it('treats an invalid bearer token as anonymous (soft guard)', async () => {
		const app = await getApp();
		const { status } = await call(app, 'POST', '/api/auth/invite', {
			body: { email: uniqueEmail() },
			token: 'not-a-real-token',
		});
		expect(status).toBe(200);
	});

	it('422 on a malformed email', async () => {
		const app = await getApp();
		const { status, body } = await call(app, 'POST', '/api/auth/invite', {
			body: { email: 'nope' },
		});
		expect(status).toBe(422);
		expect(body.error.code).toBe(enum$error.codes.VALIDATION_FAILED);
	});
});

describe('POST /api/auth/signup', () => {
	it('completes an invite: verified user + issued tokens', async () => {
		const app = await getApp();
		const email = uniqueEmail();
		const { inviteToken } = await requestInvite(app, email);

		const { status, body } = await call(app, 'POST', '/api/auth/signup', {
			body: {
				token: inviteToken,
				name: 'Ada Lovelace',
				password: 'password123',
			},
		});
		expect(status).toBe(200);
		expect(typeof body.data.accessToken).toBe('string');
		expect(typeof body.data.refreshToken).toBe('string');
		// no internal refresh-token row id in the client response
		expect(body.data.id).toBeUndefined();

		const [user] = await pg()
			.select()
			.from(users)
			.where(eq(users.email, email));
		expect(user.name).toBe('Ada Lovelace');
		expect(user.email_verified_at).not.toBeNull();
		expect(user.username).toBeNull();

		const [inv] = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, email));
		expect(inv.status).toBe('accepted');
		expect(inv.user_id).toBe(user.id);
	});

	it('rejects an already-used token', async () => {
		const app = await getApp();
		const { inviteToken } = await requestInvite(app, uniqueEmail());
		const done = { token: inviteToken, name: 'A B', password: 'password123' };
		await call(app, 'POST', '/api/auth/signup', { body: done });

		const { status, body } = await call(app, 'POST', '/api/auth/signup', {
			body: done,
		});
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.INVITE_TOKEN_INVALID);
	});

	it('rejects an unknown token', async () => {
		const app = await getApp();
		const { status, body } = await call(app, 'POST', '/api/auth/signup', {
			body: { token: 'made-up', name: 'A B', password: 'password123' },
		});
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.INVITE_TOKEN_INVALID);
	});

	it('422 when name is missing', async () => {
		const app = await getApp();
		const { inviteToken } = await requestInvite(app, uniqueEmail());
		const { status } = await call(app, 'POST', '/api/auth/signup', {
			body: { token: inviteToken, password: 'password123' },
		});
		expect(status).toBe(422);
	});

	it('422 when name breaks the pattern (leading dot)', async () => {
		const app = await getApp();
		const { inviteToken } = await requestInvite(app, uniqueEmail());
		const { status } = await call(app, 'POST', '/api/auth/signup', {
			body: { token: inviteToken, name: '.nope', password: 'password123' },
		});
		expect(status).toBe(422);
	});

	it('409 when the requested username is taken', async () => {
		const app = await getApp();
		await signup(app, { username: 'ada' });
		const { inviteToken } = await requestInvite(app, uniqueEmail());

		const { status, body } = await call(app, 'POST', '/api/auth/signup', {
			body: {
				token: inviteToken,
				name: 'Someone Else',
				username: 'ada',
				password: 'password123',
			},
		});
		expect(status).toBe(409);
		expect(body.error.code).toBe(enum$error.codes.USERNAME_ALREADY_EXISTS);
	});

	it('accepts an optional username and lowercases it', async () => {
		const app = await getApp();
		const { inviteToken } = await requestInvite(app, uniqueEmail());
		const { status, body } = await call(app, 'POST', '/api/auth/signup', {
			body: {
				token: inviteToken,
				name: 'Case Test',
				username: 'MixedName',
				password: 'password123',
			},
		});
		expect(status).toBe(200);
		const me = await call(app, 'GET', '/api/user/me', {
			token: body.data.accessToken,
		});
		expect(me.body.data.username).toBe('mixedname');
	});
});

describe('POST /api/auth/signin', () => {
	it('returns a fresh token pair for valid credentials', async () => {
		const app = await getApp();
		const s = await signup(app);

		const { status, body } = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: s.password },
		});
		expect(status).toBe(200);
		expect(typeof body.data.accessToken).toBe('string');
		expect(body.data.refreshToken).not.toBe(s.refreshToken);
	});

	it('401 on wrong password', async () => {
		const app = await getApp();
		const s = await signup(app);
		const { status, body } = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: 'wrong-password' },
		});
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.INVALID_CREDENTIALS);
	});

	it('401 on unknown email', async () => {
		const app = await getApp();
		const { status, body } = await call(app, 'POST', '/api/auth/signin', {
			body: { email: uniqueEmail(), password: 'password123' },
		});
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.INVALID_CREDENTIALS);
	});

	it('401 for an OAuth-only user (no password set)', async () => {
		const app = await getApp();
		const email = uniqueEmail('oauth');
		await insertUser({ email, hash: null, emailVerified: true });

		const { status, body } = await call(app, 'POST', '/api/auth/signin', {
			body: { email, password: 'anything-goes' },
		});
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.INVALID_CREDENTIALS);
	});

	it('matches the email case-insensitively', async () => {
		const app = await getApp();
		const s = await signup(app);
		const { status } = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email.toUpperCase(), password: s.password },
		});
		expect(status).toBe(200);
	});

	it('422 when a field is missing', async () => {
		const app = await getApp();
		const missingPassword = await call(app, 'POST', '/api/auth/signin', {
			body: { email: uniqueEmail() },
		});
		expect(missingPassword.status).toBe(422);
		const missingEmail = await call(app, 'POST', '/api/auth/signin', {
			body: { password: 'password123' },
		});
		expect(missingEmail.status).toBe(422);
	});

	it('no internal refresh-token id in the response', async () => {
		const app = await getApp();
		const s = await signup(app);
		const { body } = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: s.password },
		});
		expect(body.data.id).toBeUndefined();
	});
});

describe('password forgot / reset', () => {
	it('forgot returns ok even for an unknown email', async () => {
		const app = await getApp();
		const { status, body } = await call(
			app,
			'POST',
			'/api/auth/password/forgot',
			{
				body: { email: uniqueEmail() },
			},
		);
		expect(status).toBe(200);
		expect(body.ok).toBe(true);
	});

	it('reset changes the password and revokes existing sessions', async () => {
		const app = await getApp();
		const s = await signup(app);
		const { resetToken } = await requestPasswordReset(app, s.email);

		const { status } = await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: resetToken, password: 'fresh-password-1' },
		});
		expect(status).toBe(200);

		const replay = await call(app, 'POST', '/api/session/refresh', {
			body: { refreshToken: s.refreshToken },
		});
		expect(replay.status).toBe(401);

		const signin = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: 'fresh-password-1' },
		});
		expect(signin.status).toBe(200);
	});

	it('reset rejects a bad token', async () => {
		const app = await getApp();
		const { status, body } = await call(
			app,
			'POST',
			'/api/auth/password/reset',
			{
				body: { token: 'nope', password: 'fresh-password-1' },
			},
		);
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.VERIFICATION_TOKEN_INVALID);
	});

	it('reset rejects a token that has already been used', async () => {
		const app = await getApp();
		const s = await signup(app);
		const { resetToken } = await requestPasswordReset(app, s.email);
		await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: resetToken, password: 'fresh-password-1' },
		});

		const again = await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: resetToken, password: 'fresh-password-2' },
		});
		expect(again.status).toBe(401);
		expect(again.body.error.code).toBe(
			enum$error.codes.VERIFICATION_TOKEN_INVALID,
		);
	});

	it('reset rejects an expired token', async () => {
		const app = await getApp();
		const s = await signup(app);
		const { resetToken } = await requestPasswordReset(app, s.email);
		await expireVerificationToken(resetToken as string);

		const { status, body } = await call(
			app,
			'POST',
			'/api/auth/password/reset',
			{ body: { token: resetToken, password: 'fresh-password-1' } },
		);
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.VERIFICATION_TOKEN_INVALID);
	});

	it('reset revokes every session, across devices', async () => {
		const app = await getApp();
		const s = await signup(app);
		// a second "device" — sign in again for another refresh token
		const second = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: s.password },
		});
		const secondRefresh = second.body.data.refreshToken as string;

		const { resetToken } = await requestPasswordReset(app, s.email);
		await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: resetToken, password: 'fresh-password-1' },
		});

		for (const token of [s.refreshToken, secondRefresh]) {
			const r = await call(app, 'POST', '/api/session/refresh', {
				body: { refreshToken: token },
			});
			expect(r.status).toBe(401);
		}
	});

	it('an OAuth-only user can set a first password via forgot + reset', async () => {
		const app = await getApp();
		const email = uniqueEmail('oauth');
		await insertUser({ email, hash: null, emailVerified: true });

		const { status: forgotStatus, resetToken } = await requestPasswordReset(
			app,
			email,
		);
		expect(forgotStatus).toBe(200);
		expect(resetToken).toBeTruthy();

		const reset = await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: resetToken, password: 'first-password-1' },
		});
		expect(reset.status).toBe(200);

		const signin = await call(app, 'POST', '/api/auth/signin', {
			body: { email, password: 'first-password-1' },
		});
		expect(signin.status).toBe(200);
	});

	it('forgot 422s on a malformed email', async () => {
		const app = await getApp();
		const { status } = await call(app, 'POST', '/api/auth/password/forgot', {
			body: { email: 'not-an-email' },
		});
		expect(status).toBe(422);
	});

	it('reset 422s on a too-short password', async () => {
		const app = await getApp();
		const { status } = await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: 'whatever', password: 'short' },
		});
		expect(status).toBe(422);
	});
});

describe('invite re-issue lifecycle', () => {
	it('issues a fresh invite once the previous one has expired', async () => {
		const app = await getApp();
		const email = uniqueEmail();
		await call(app, 'POST', '/api/auth/invite', { body: { email } });
		await expireInvite(email);

		const { status } = await call(app, 'POST', '/api/auth/invite', {
			body: { email },
		});
		expect(status).toBe(200);

		const rows = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, email));
		expect(rows).toHaveLength(2);
		expect(rows.filter((r) => r.status === 'pending')).toHaveLength(1);
		expect(rows.filter((r) => r.status === 'expired')).toHaveLength(1);
	});

	it('issues a fresh invite after the previous one was revoked', async () => {
		const app = await getApp();
		const inviter = await signup(app);
		const email = uniqueEmail();
		await call(app, 'POST', '/api/auth/invite', {
			body: { email },
			token: inviter.accessToken,
		});
		await call(app, 'POST', '/api/auth/invite/revoke', {
			body: { email },
			token: inviter.accessToken,
		});

		const { status } = await call(app, 'POST', '/api/auth/invite', {
			body: { email },
		});
		expect(status).toBe(200);

		const [pending] = await pg()
			.select()
			.from(invites)
			.where(and(eq(invites.email, email), eq(invites.status, 'pending')));
		expect(pending).toBeTruthy();
	});

	it('signup 409s (and expires the invite) if a user appeared meanwhile', async () => {
		const app = await getApp();
		const email = uniqueEmail();
		const { inviteToken } = await requestInvite(app, email);

		// a user for that email is created by another path (simulated directly)
		await service$user.create({
			email,
			hash: null,
			emailVerifiedAt: new Date(),
		});

		const { status, body } = await call(app, 'POST', '/api/auth/signup', {
			body: { token: inviteToken, name: 'Too Late', password: 'password123' },
		});
		expect(status).toBe(409);
		expect(body.error.code).toBe(enum$error.codes.EMAIL_ALREADY_EXISTS);

		const [inv] = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, email));
		expect(inv.status).toBe('expired');
	});

	it('signup rejects an expired invite token', async () => {
		const app = await getApp();
		const email = uniqueEmail();
		const { inviteToken } = await requestInvite(app, email);
		await expireInvite(email);

		const { status, body } = await call(app, 'POST', '/api/auth/signup', {
			body: { token: inviteToken, name: 'Late One', password: 'password123' },
		});
		expect(status).toBe(401);
		expect(body.error.code).toBe(enum$error.codes.INVITE_TOKEN_INVALID);
	});
});

describe('validation bounds', () => {
	const cases: Array<[string, Record<string, unknown>]> = [
		['token missing', { name: 'A B', password: 'password123' }],
		['password too short', { name: 'A B', password: 'short12' }],
		['password too long', { name: 'A B', password: 'x'.repeat(129) }],
		['name too long', { name: 'x'.repeat(65), password: 'password123' }],
		['name with double dot', { name: 'a..b', password: 'password123' }],
		['name with trailing dot', { name: 'ab.', password: 'password123' }],
		['name with trailing space', { name: 'a b ', password: 'password123' }],
		[
			'username too short',
			{ name: 'A B', username: 'ab', password: 'password123' },
		],
		[
			'username with space',
			{ name: 'A B', username: 'a b', password: 'password123' },
		],
	];

	for (const [label, extra] of cases) {
		it(`signup 422s: ${label}`, async () => {
			const app = await getApp();
			const { inviteToken } = await requestInvite(app, uniqueEmail());
			const body: Record<string, unknown> = { ...extra };
			if (label !== 'token missing') body.token = inviteToken;
			const { status } = await call(app, 'POST', '/api/auth/signup', { body });
			expect(status).toBe(422);
		});
	}
});

// --- review/hardening regressions ----------------------------------------

/** The notify client mock installed by tests/setup.ts. */
const notify = () =>
	service$notify.send as unknown as Mock<typeof service$notify.send>;

describe('enumeration: no answer differs for registered addresses', () => {
	it('forgot answers 200 for a real account even when the email cannot be sent', async () => {
		const app = await getApp();
		const s = await signup(app);
		notify().mockRejectedValueOnce(new Error('notify down'));
		const real = await requestPasswordReset(app, s.email);
		const unknown = await requestPasswordReset(app, uniqueEmail('nobody'));
		expect(real.status).toBe(200);
		expect(unknown.status).toBe(200);

		// the unsent token was dropped
		const user = await service$user.find({ email: s.email });
		const rows = await pg()
			.select()
			.from(verification_tokens)
			.where(eq(verification_tokens.user_id, user?.id ?? ''));
		expect(rows).toHaveLength(0);
	});
});

describe('invite: failures and races', () => {
	it('a failed send drops the invite, so a retry is not blocked as pending', async () => {
		const app = await getApp();
		const email = uniqueEmail('retry');
		notify().mockRejectedValueOnce(new Error('notify down'));
		const first = await requestInvite(app, email);
		expect(first.status).toBe(200);
		const after = await pg()
			.select()
			.from(invites)
			.where(eq(invites.email, email));
		expect(after).toHaveLength(0);

		const retry = await requestInvite(app, email);
		expect(retry.status).toBe(200);
		expect(retry.inviteToken).toBeTruthy();
	});

	it('concurrent invites for one address leave exactly one pending invite', async () => {
		const app = await getApp();
		const email = uniqueEmail('race');
		const sends = sendCalls();
		const results = await Promise.all(
			[1, 2, 3, 4].map(() =>
				call(app, 'POST', '/api/auth/invite', { body: { email } }),
			),
		);
		// every caller gets the usual answer; only one invite is made and sent
		expect(results.map((r) => r.status)).toEqual([200, 200, 200, 200]);
		expect(sendCalls() - sends).toBe(1);
		const pending = await pg()
			.select()
			.from(invites)
			.where(and(eq(invites.email, email), eq(invites.status, 'pending')));
		expect(pending).toHaveLength(1);
	});

	it('the invite link keeps a query string already in CLIENT_URL', async () => {
		const app = await getApp();
		const previous = process.env.CLIENT_URL;
		process.env.CLIENT_URL = 'http://localhost:5173/join?src=mail';
		notify().mockClear();
		try {
			const { inviteToken } = await requestInvite(app, uniqueEmail('link'));
			const html = notify().mock.calls[0]?.[0].html ?? '';
			const href = html.match(/href="([^"]+)"/)?.[1] ?? '';
			const link = new URL(href.replaceAll('&amp;', '&'));
			expect(link.searchParams.get('src')).toBe('mail');
			expect(link.searchParams.get('token')).toBe(inviteToken ?? '');
		} finally {
			process.env.CLIENT_URL = previous;
		}
	});

	it('the reset link keeps the path and query already in CLIENT_URL', async () => {
		const app = await getApp();
		const s = await signup(app);
		const previous = process.env.CLIENT_URL;
		process.env.CLIENT_URL = 'http://localhost:5173/app/?src=mail';
		notify().mockClear();
		try {
			const { resetToken } = await requestPasswordReset(app, s.email);
			const html = notify().mock.calls[0]?.[0].html ?? '';
			const href = html.match(/href="([^"]+)"/)?.[1] ?? '';
			const link = new URL(href.replaceAll('&amp;', '&'));
			expect(link.pathname).toBe('/app/reset-password');
			expect(link.searchParams.get('src')).toBe('mail');
			expect(link.searchParams.get('token')).toBe(resetToken ?? '');
		} finally {
			process.env.CLIENT_URL = previous;
		}
	});

	it('signup with an unknown token is refused before the password is hashed', async () => {
		const app = await getApp();
		const hash = spyOn(utils$password, 'hash');
		try {
			const r = await call(app, 'POST', '/api/auth/signup', {
				body: { token: 'garbage', name: 'A B', password: 'password123' },
			});
			expect(r.status).toBe(401);
			expect(r.body.error.code).toBe(enum$error.codes.INVITE_TOKEN_INVALID);
			expect(hash).not.toHaveBeenCalled();
		} finally {
			hash.mockRestore();
		}
	});
});

describe('password reset: everything older stops working', () => {
	it('reset also stops access tokens already handed out (strict routes)', async () => {
		const app = await getApp();
		const s = await signup(app);
		const { resetToken } = await requestPasswordReset(app, s.email);
		await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: resetToken, password: 'brand-new-pw1' },
		});

		const strict = await call(app, 'POST', '/api/auth/password/change', {
			token: s.accessToken,
			body: { current: 'brand-new-pw1', next: 'attacker-pw-1' },
		});
		expect(strict.status).toBe(401);
		expect(strict.body.error.code).toBe(enum$error.codes.INVALID_TOKEN);
		const username = await call(app, 'POST', '/api/user/change/username', {
			token: s.accessToken,
			body: { username: 'stolen' },
		});
		expect(username.status).toBe(401);

		// a fresh sign-in after the reset is a new session and works
		const signin = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: 'brand-new-pw1' },
		});
		const fresh = await call(app, 'POST', '/api/auth/password/change', {
			token: signin.body.data.accessToken,
			body: { current: 'brand-new-pw1', next: 'newer-pw-123' },
		});
		expect(fresh.status).toBe(200);
	});

	it('using a newer reset link retires the older ones', async () => {
		const app = await getApp();
		const s = await signup(app);
		const older = await requestPasswordReset(app, s.email);
		const newer = await requestPasswordReset(app, s.email);
		const used = await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: newer.resetToken, password: 'pw-newer-123' },
		});
		expect(used.status).toBe(200);

		const stale = await call(app, 'POST', '/api/auth/password/reset', {
			body: { token: older.resetToken, password: 'pw-older-123' },
		});
		expect(stale.status).toBe(401);
		expect(stale.body.error.code).toBe(
			enum$error.codes.VERIFICATION_TOKEN_INVALID,
		);
	});
});

describe('signin: unknown-email path', () => {
	it('a failed dummy hash is not cached: the next unknown-email signin is a plain 401', async () => {
		const app = await getApp();
		dummyHash.reset();
		const hash = spyOn(utils$password, 'hash').mockRejectedValueOnce(
			new Error('out of memory'),
		);
		try {
			const body = { email: uniqueEmail('ghost'), password: 'whatever-1' };
			const first = await call(app, 'POST', '/api/auth/signin', { body });
			expect(first.status).toBe(500);
			const second = await call(app, 'POST', '/api/auth/signin', { body });
			expect(second.status).toBe(401);
			expect(second.body.error.code).toBe(enum$error.codes.INVALID_CREDENTIALS);
		} finally {
			hash.mockRestore();
		}
	});
});

describe('field rules: names and passwords', () => {
	for (const name of [
		'José',
		"O'Brien",
		'O’Brien',
		'Anne-Marie',
		'李雷',
		'J. R. R. Tolkien',
	]) {
		it(`accepts the name ${JSON.stringify(name)}`, async () => {
			const app = await getApp();
			const s = await signup(app, { name });
			const me = await call(app, 'GET', '/api/user/me', {
				token: s.accessToken,
			});
			expect(me.body.data.name).toBe(name);
		});
	}

	it('stores a decomposed name in NFC', async () => {
		const app = await getApp();
		const s = await signup(app, { name: 'Jose\u0301' });
		const me = await call(app, 'GET', '/api/user/me', {
			token: s.accessToken,
		});
		expect(me.body.data.name).toBe('José');
	});

	it('accepts a long passphrase (up to 128)', async () => {
		const app = await getApp();
		const password = 'correct horse battery staple '.repeat(4).slice(0, 128);
		const s = await signup(app, { password });
		const signin = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password },
		});
		expect(signin.status).toBe(200);
	});

	it('a password typed decomposed at signup signs in when typed composed', async () => {
		const app = await getApp();
		const s = await signup(app, { password: 'cafe\u0301-latte-1' });
		const signin = await call(app, 'POST', '/api/auth/signin', {
			body: { email: s.email, password: 'café-latte-1' },
		});
		expect(signin.status).toBe(200);
	});
});
