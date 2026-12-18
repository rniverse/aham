import { config } from '@config';
import { pg } from '@connections';
import { verification_tokens } from '@db/schema';
import { AppError, enum$error } from '@enums/errors.enum';
import { and, eq, gt, isNull } from '@rniverse/connectors/drizzle';
import { date } from '@rniverse/utils/datetime';
import { ulid } from '@rniverse/utils/id';
import { log } from '@rniverse/utils/logger';
import { password as utils$password } from '@rniverse/utils/password';
import type { RequestMeta } from '@utils';
import { utils$token } from '@utils/token.util';
import { service$cache } from './cache.service';
import { service$invite } from './invite.service';
import { service$notify } from './notify.service';
import { service$oauth } from './oauth';
import { service$session } from './session.service';
import { service$user } from './user.service';

// short-lived cache windows for the OAuth handshake (spec §8)
const OAUTH_STATE_TTL_SECONDS = 60 * 10;
const OAUTH_EXCHANGE_TTL_SECONDS = 60;

// A random 16-byte key colliding even once is already near impossible; more
// than this many in a row means the cache is broken, not unlucky.
const STASH_ATTEMPTS = 3;

/**
 * The sign-in `redirect`, if its origin is allowed. The callback sends the
 * browser there with the one-time exchange code, so an open redirect would
 * hand that code (and the account) to any site that started the flow.
 */
function __allowedRedirect(redirect: string | undefined): string | undefined {
	if (redirect === undefined) return undefined;
	const url = URL.canParse(redirect) ? new URL(redirect) : undefined;
	if (!url || !config.oauth.redirectOrigins.includes(url.origin)) {
		log.warn({ redirect }, 'auth.oauth.start: redirect not allowed');
		throw new AppError(enum$error.key.OAUTH_REDIRECT_NOT_ALLOWED);
	}
	return url.toString();
}

/** Store `value` under a fresh random key `${prefix}${key}`; returns the key. */
async function __stash(prefix: string, value: string, ttlSeconds: number) {
	for (let attempt = 0; attempt < STASH_ATTEMPTS; attempt++) {
		const key = utils$token.random(16);
		if (await service$cache.acquire(`${prefix}${key}`, value, ttlSeconds)) {
			return key;
		}
	}
	throw new AppError(enum$error.key.INTERNAL_ERROR);
}

function getProvider(provider: string) {
	const providerService = service$oauth[provider as keyof typeof service$oauth];
	if (!providerService)
		throw new AppError(enum$error.key.OAUTH_PROVIDER_UNKNOWN);
	return providerService;
}

async function consumeVerificationToken(
	rawToken: string,
	type: 'password_reset',
) {
	const client = pg();
	const hash = await utils$token.digest(rawToken);
	const [row] = await client
		.update(verification_tokens)
		.set({ used_at: new Date() })
		.where(
			and(
				eq(verification_tokens.token_hash, hash),
				eq(verification_tokens.type, type),
				isNull(verification_tokens.used_at),
				gt(verification_tokens.expires_at, new Date()),
			),
		)
		.returning();

	if (!row) throw new AppError(enum$error.key.VERIFICATION_TOKEN_INVALID);
	return row;
}

// --- signin -------------------------------------------------------------

let __dummy: Promise<string> | undefined;
/** A real hash of a throwaway value, made once, for the unknown-email path. */
const __dummyHash = () => {
	__dummy ??= utils$password.hash(utils$token.random());
	return __dummy;
};

async function signin(
	input: { email: string; password: string },
	meta: RequestMeta = {},
) {
	const user = await service$user.find({ email: input.email });
	if (!user?.hash) {
		// Hash anyway so an unknown email takes as long as a wrong password and
		// response time doesn't reveal which addresses have accounts.
		await utils$password.verify(input.password, await __dummyHash());
		log.warn('auth.signin: unknown email');
		throw new AppError(enum$error.key.INVALID_CREDENTIALS);
	}

	const isValid = await utils$password.verify(input.password, user.hash);
	if (!isValid) {
		log.warn({ userId: user.id }, 'auth.signin: wrong password');
		throw new AppError(enum$error.key.INVALID_CREDENTIALS);
	}
	if (!user.email_verified_at) {
		log.warn({ userId: user.id }, 'auth.signin: email not verified');
		throw new AppError(enum$error.key.EMAIL_NOT_VERIFIED);
	}

	const { tokens } = await service$session.issue(user, meta);
	log.info({ userId: user.id }, 'auth.signin: success');
	return tokens;
}

// --- password -------------------------------------------------------------

const password = {
	forgot: async (emailAddress: string) => {
		const user = await service$user.find({ email: emailAddress });
		if (!user) return; // don't leak whether the email exists

		const rawToken = utils$token.random();
		const tokenHash = await utils$token.digest(rawToken);
		const client = pg();
		await client.insert(verification_tokens).values({
			id: ulid.generate(),
			user_id: user.id,
			token_hash: tokenHash,
			type: 'password_reset',
			expires_at: date().add(1, 'hour').toDate(),
			created_at: new Date(),
		});

		const link = `${config.url.client}/reset-password?token=${rawToken}`;
		await service$notify.send({
			to: user.email,
			subject: 'Reset your password',
			html: `<p>Reset your password: <a href="${link}">Reset password</a></p>`,
		});
		log.info({ userId: user.id }, 'auth.password.forgot: reset email sent');
	},

	reset: async (rawToken: string, newPassword: string) => {
		const verification = await consumeVerificationToken(
			rawToken,
			'password_reset',
		);
		const hash = await utils$password.hash(newPassword);
		const user = await service$user.change.password(verification.user_id, hash);
		await service$session.revoke.user(user.id); // reset ⇒ logout everywhere
		log.info(
			{ userId: user.id },
			'auth.password.reset: success, sessions revoked',
		);
		return user;
	},

	change: async (id: string, current: string, next: string) => {
		const user = await service$user.find({ id });
		if (!user?.hash) throw new AppError(enum$error.key.NOT_FOUND);

		const isValid = await utils$password.verify(current, user.hash);
		if (!isValid) {
			log.warn({ userId: id }, 'auth.password.change: wrong current password');
			throw new AppError(enum$error.key.INVALID_CREDENTIALS);
		}

		const hash = await utils$password.hash(next);
		// deliberately no revoke — change leaves other sessions alone
		const updated = await service$user.change.password(id, hash);
		log.info({ userId: id }, 'auth.password.change: success');
		return updated;
	},
};

// --- oauth --------------------------------------------------------------

const oauth = {
	start: async (provider: string, redirect?: string) => {
		const providerService = getProvider(provider);
		const allowed = __allowedRedirect(redirect);
		const state = await __stash(
			'oauth:state:',
			JSON.stringify({ provider, redirect: allowed }),
			OAUTH_STATE_TTL_SECONDS,
		);
		const url = providerService.start(state);
		return { url };
	},

	callback: async (
		provider: string,
		code: string,
		state: string,
		meta: RequestMeta = {},
	) => {
		const providerService = getProvider(provider);

		const cached = await service$cache.pop(`oauth:state:${state}`);
		const parsed = cached
			? (JSON.parse(cached) as { provider: string; redirect?: string })
			: null;
		if (!parsed || parsed.provider !== provider) {
			log.warn({ provider }, 'auth.oauth.callback: state mismatch');
			throw new AppError(enum$error.key.OAUTH_STATE_MISMATCH);
		}

		const profile = await providerService.callback(code);
		let user = await service$user.find({ email: profile.email });

		const account = {
			provider,
			providerAccountId: profile.providerAccountId,
		};

		if (user) {
			const linked = await service$user.oauth.find(account);
			if (!linked) {
				if (!profile.emailVerified) {
					log.warn(
						{ userId: user.id, provider },
						'auth.oauth.callback: provider email not verified, refusing link',
					);
					throw new AppError(enum$error.key.OAUTH_EMAIL_UNVERIFIED);
				}
				await service$user.oauth.link(user.id, account);
				log.info(
					{ userId: user.id, provider },
					'auth.oauth.callback: linked to existing user',
				);
			}
		} else {
			// Never create an account for an address the provider hasn't
			// verified: the row would block the real owner's invite for good.
			if (!profile.emailVerified) {
				log.warn(
					{ provider },
					'auth.oauth.callback: unverified email, no account',
				);
				throw new AppError(enum$error.key.OAUTH_EMAIL_UNVERIFIED);
			}
			user = await service$user.create({
				email: profile.email,
				name: profile.name ?? null,
				hash: null,
				emailVerifiedAt: new Date(),
			});
			await service$user.oauth.link(user.id, account);
			// the account exists now — any outstanding invite link is dead
			await service$invite.expirePending(profile.email);
			log.info(
				{ userId: user.id, provider },
				'auth.oauth.callback: new user created',
			);
		}

		if (!user.email_verified_at)
			throw new AppError(enum$error.key.EMAIL_NOT_VERIFIED);

		// Tokens never travel in the redirect URL itself (browser history, server
		// logs, and Referer headers would all see them). Instead: stash them
		// behind a short-lived, single-use code, and hand the frontend only that.
		const { tokens } = await service$session.issue(user, meta);
		const ticket = await __stash(
			'oauth:exchange:',
			JSON.stringify(tokens),
			OAUTH_EXCHANGE_TTL_SECONDS,
		);
		return { code: ticket, redirect: parsed.redirect };
	},

	exchange: async (code: string) => {
		const raw = await service$cache.pop(`oauth:exchange:${code}`);
		if (!raw) throw new AppError(enum$error.key.INVALID_TOKEN);
		return JSON.parse(raw) as { accessToken: string; refreshToken: string };
	},
};

export const service$auth = { signin, password, oauth };
