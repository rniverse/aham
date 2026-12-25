import { config } from '@config';
import { pg } from '@connections';
import { users, verification_tokens } from '@db/schema';
import { AppError, enum$error } from '@enums/errors.enum';
import { and, eq, gt, isNull, ne } from '@rniverse/connectors/drizzle';
import { date } from '@rniverse/utils/datetime';
import { ulid } from '@rniverse/utils/id';
import { lazy } from '@rniverse/utils/lazy';
import { log } from '@rniverse/utils/logger';
import { password as utils$password } from '@rniverse/utils/password';
import { t } from '@rniverse/utils/valibot';
import { name as schema$name } from '@schema/fields';
import { normalizeEmail, type RequestMeta } from '@utils';
import { utils$token } from '@utils/token.util';
import { service$cache } from './cache.service';
import { service$invite } from './invite.service';
import { service$notify } from './notify.service';
import { service$oauth } from './oauth';
import type { Profile } from './oauth/base.service';
import { service$session } from './session.service';
import { service$user, uniqueViolation } from './user.service';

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
		// Attacker-supplied: log only the origin (or a short prefix), never the
		// whole value verbatim.
		log.warn(
			{ redirectOrigin: url?.origin ?? redirect.slice(0, 64) },
			'auth.oauth.start: redirect not allowed',
		);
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

/**
 * A real hash of a throwaway value, made once, for the unknown-email path.
 * `lazy` caches only a successful hash: caching the promise itself kept a
 * failed first hash forever, and every unknown-email sign-in then failed
 * with a 500 that told it apart from a wrong password. Exported so tests
 * can `reset()` it.
 */
export const dummyHash = lazy(() => utils$password.hash(utils$token.random()));

async function signin(
	input: { email: string; password: string },
	meta: RequestMeta = {},
) {
	const user = await service$user.find({ email: input.email });
	if (!user?.hash) {
		// Hash anyway so an unknown email takes as long as a wrong password and
		// response time doesn't reveal which addresses have accounts.
		await utils$password.verify(input.password, await dummyHash.get());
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

	// A reset may have landed while the password was being verified. Issue
	// under the user's lock, and only if that password is still the current one.
	const tokens = await pg().transaction(async (tx) => {
		await service$session.lock(user.id, tx);
		const [current] = await tx
			.select({ hash: users.hash })
			.from(users)
			.where(eq(users.id, user.id));
		if (current?.hash !== user.hash) {
			log.warn({ userId: user.id }, 'auth.signin: password changed meanwhile');
			throw new AppError(enum$error.key.INVALID_CREDENTIALS);
		}
		const issued = await service$session.issue(user, meta, undefined, tx);
		return issued.tokens;
	});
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
		const id = ulid.generate();
		await client.insert(verification_tokens).values({
			id,
			user_id: user.id,
			token_hash: tokenHash,
			type: 'password_reset',
			expires_at: date().add(config.ttl.PASSWORD_RESET, 'second').toDate(),
			created_at: new Date(),
		});

		// CLIENT_URL may carry a path or a query of its own: keep both.
		const link = new URL(config.url.client);
		link.pathname = `${link.pathname.replace(/\/$/, '')}/reset-password`;
		link.searchParams.set('token', rawToken);
		try {
			await service$notify.send({
				to: user.email,
				subject: 'Reset your password',
				html: `<p>Reset your password: <a href="${link}">Reset password</a></p>`,
			});
			log.info({ userId: user.id }, 'auth.password.forgot: reset email sent');
		} catch (error) {
			// Same answer as for an unknown address: a 502 only for real
			// accounts would tell which addresses exist whenever notify is down.
			await client
				.delete(verification_tokens)
				.where(eq(verification_tokens.id, id));
			log.error(
				{ userId: user.id, err: error },
				'auth.password.forgot: send failed',
			);
		}
	},

	reset: async (rawToken: string, newPassword: string) => {
		const verification = await consumeVerificationToken(
			rawToken,
			'password_reset',
		);
		// Using one reset link retires every other outstanding one: an older
		// email left in a mailbox must not reset the password again.
		await pg()
			.update(verification_tokens)
			.set({ used_at: new Date() })
			.where(
				and(
					eq(verification_tokens.user_id, verification.user_id),
					eq(verification_tokens.type, 'password_reset'),
					isNull(verification_tokens.used_at),
					ne(verification_tokens.id, verification.id),
				),
			);
		const hash = await utils$password.hash(newPassword);
		const user = await service$user.change.password(verification.user_id, hash);
		// reset ⇒ logout everywhere, including access tokens already out there
		await service$session.revoke.user(user.id);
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

// Spec §8. Cache entries: oauth:state:{state} (provider leg),
// oauth:exchange:{code} (client leg), oauth:exchange:used:{code} (reuse).
type OAuthState = {
	provider: string;
	redirect?: string;
	/** aham's own PKCE verifier and nonce for the provider; never leave aham. */
	verifier: string;
	nonce: string;
	/** The client's PKCE challenge, checked at `exchange`. */
	challenge: string;
};
/**
 * What an exchange code stands for. `at` is when (ms), so a logout-everywhere
 * in between still counts.
 */
type OAuthTicket = { userId: string; challenge: string; at: number };
type UsedCode = { familyId: string; challenge: string };

const __exchangeKey = (code: string) => `oauth:exchange:${code}`;
const __usedKey = (code: string) => `oauth:exchange:used:${code}`;

const __verifies = (verifier: string, challenge: string) =>
	utils$token.same(utils$token.challenge(verifier), challenge);
/** Constraint a concurrent first sign-in with the same account trips. */
const OAUTH_ACCOUNT_UNIQUE =
	'oauth_accounts_provider_provider_account_id_unique';

/** A provider display name, kept only if it passes the signup name rules. */
function __displayName(raw: unknown): string | null {
	if (typeof raw !== 'string') return null;
	const parsed = t.safeParse(schema$name, raw.trim());
	return parsed.success ? parsed.output : null;
}

/** Consume the callback's `state`: it works once, for its own provider. */
async function __claimState(
	provider: string,
	state: string | undefined,
): Promise<OAuthState> {
	const cached = state ? await service$cache.pop(`oauth:state:${state}`) : null;
	const parsed = cached ? (JSON.parse(cached) as OAuthState) : null;
	if (!parsed || parsed.provider !== provider) {
		log.warn({ provider }, 'auth.oauth.callback: state mismatch');
		throw new AppError(enum$error.key.OAUTH_STATE_MISMATCH);
	}
	return parsed;
}

/** True when a failed provisioning lost a race another request just won. */
function __lostRace(error: unknown) {
	if (
		error instanceof AppError &&
		error.key === enum$error.key.EMAIL_ALREADY_EXISTS
	) {
		return true;
	}
	return uniqueViolation(error) === OAUTH_ACCOUNT_UNIQUE;
}

/**
 * The user a provider identity signs in as. The provider's account id
 * (`sub`) decides first: a linked account signs in as the user it is linked
 * to, whatever email the provider reports now. The email only matters for
 * an identity seen for the first time, and then only if the provider says
 * it is verified: it either links to the account with that address or
 * creates one, in one transaction.
 */
async function __resolveOAuthUser(provider: string, profile: Profile) {
	const account = { provider, providerAccountId: profile.providerAccountId };
	const email = normalizeEmail(profile.email);

	// Two passes at most: a concurrent first sign-in may create the user or
	// the link between our lookup and our insert; the second pass finds it.
	for (let attempt = 0; ; attempt++) {
		const linked = await service$user.oauth.find(account);
		if (linked) {
			const user = await service$user.find({ id: linked.user_id });
			if (!user) throw new AppError(enum$error.key.NOT_FOUND);
			return user;
		}

		// Never link or create for an address the provider hasn't verified:
		// that would hand its account to whoever claims it at the provider.
		if (!profile.emailVerified) {
			log.warn({ provider }, 'auth.oauth.callback: unverified email, refused');
			throw new AppError(enum$error.key.OAUTH_EMAIL_UNVERIFIED);
		}

		try {
			return await pg().transaction(async (tx) => {
				const existing = await service$user.find({ email }, tx);
				if (existing) {
					await service$user.oauth.link(existing.id, account, tx);
					log.info(
						{ userId: existing.id, provider },
						'auth.oauth.callback: linked to existing user',
					);
					return existing;
				}
				const created = await service$user.create(
					{
						email,
						name: __displayName(profile.name),
						hash: null,
						emailVerifiedAt: new Date(),
					},
					tx,
				);
				await service$user.oauth.link(created.id, account, tx);
				// the account exists now — any outstanding invite link is dead
				await service$invite.expirePending(email, tx);
				log.info(
					{ userId: created.id, provider },
					'auth.oauth.callback: new user created',
				);
				return created;
			});
		} catch (error) {
			if (attempt === 0 && __lostRace(error)) continue;
			throw error;
		}
	}
}

/**
 * A code that is gone but was already redeemed is being replayed: revoke what
 * it issued (RFC 9700 4.2.4). Only with the right verifier, so a code read
 * from a URL log alone can't sign anyone out.
 */
async function __refuseExchange(
	code: string,
	verifier: string,
): Promise<never> {
	const raw = await service$cache.get(__usedKey(code));
	const used = raw ? (JSON.parse(raw) as UsedCode) : null;
	if (used && __verifies(verifier, used.challenge)) {
		log.warn({ familyId: used.familyId }, 'auth.oauth.exchange: code reused');
		await service$session.revoke.stolen(used.familyId);
	}
	throw new AppError(enum$error.key.INVALID_TOKEN);
}

const oauth = {
	/** `challenge` is the client's PKCE challenge; returns the provider URL. */
	start: async (
		provider: string,
		input: { redirect?: string; challenge: string },
	) => {
		const providerService = getProvider(provider);
		const redirect = __allowedRedirect(input.redirect);
		const pkce = utils$token.pkce();
		const nonce = utils$token.random(16);
		const record: OAuthState = {
			provider,
			redirect,
			verifier: pkce.verifier,
			nonce,
			challenge: input.challenge,
		};
		const state = await __stash(
			'oauth:state:',
			JSON.stringify(record),
			config.ttl.OAUTH_STATE,
		);
		const url = providerService.start({
			state,
			nonce,
			challenge: pkce.challenge,
		});
		return { url };
	},

	callback: async (
		provider: string,
		input: { code?: string; state?: string; error?: string },
	) => {
		const providerService = getProvider(provider);
		const parsed = await __claimState(provider, input.state);

		// The user cancelled at the provider, or it failed: there is no code.
		if (input.error || !input.code) {
			log.warn(
				{ provider, error: input.error?.slice(0, 64) },
				'auth.oauth.callback: provider returned no code',
			);
			if (input.error === 'access_denied') {
				throw new AppError(enum$error.key.OAUTH_CANCELLED);
			}
			throw new AppError(enum$error.key.OAUTH_PROVIDER_ERROR);
		}

		const profile = await providerService.callback({
			code: input.code,
			verifier: parsed.verifier,
			nonce: parsed.nonce,
		});
		const user = await __resolveOAuthUser(provider, profile);

		if (!user.email_verified_at)
			throw new AppError(enum$error.key.EMAIL_NOT_VERIFIED);

		// Tokens never travel in the redirect URL and are never stored: the
		// short-lived, single-use code stands for the sign-in, and the session
		// is minted only for the client that proves its verifier. A code from
		// an attacker's own sign-in is useless to a victim's client.
		const ticket: OAuthTicket = {
			userId: user.id,
			challenge: parsed.challenge,
			at: Date.now(),
		};
		const code = await __stash(
			'oauth:exchange:',
			JSON.stringify(ticket),
			config.ttl.OAUTH_CODE,
		);
		return { code, redirect: parsed.redirect };
	},

	/**
	 * Trade a code for a session. A wrong verifier is refused and leaves the
	 * code usable by the client it belongs to.
	 */
	exchange: async (
		input: { code: string; verifier: string },
		meta: RequestMeta = {},
	) => {
		const { code, verifier } = input;
		const stored = await service$cache.get(__exchangeKey(code));
		if (!stored) return __refuseExchange(code, verifier);
		const ticket = JSON.parse(stored) as OAuthTicket;
		if (!__verifies(verifier, ticket.challenge)) {
			log.warn('auth.oauth.exchange: PKCE verifier mismatch');
			throw new AppError(enum$error.key.INVALID_TOKEN);
		}

		const user = await service$user.find({ id: ticket.userId });
		if (!user?.email_verified_at)
			throw new AppError(enum$error.key.INVALID_TOKEN);
		// Claim the code, mint the session and mark the code used together: a
		// concurrent replay waits for this commit, then finds the marker.
		const tokens = await pg().transaction(async (tx) => {
			await service$session.lock(user.id, tx);
			// A logout-everywhere (password reset) after the callback ends this
			// pending sign-in too. Checked under the lock, so it can't slip by.
			if (await service$session.revokedSince(user.id, ticket.at, tx)) {
				log.warn(
					{ userId: user.id },
					'auth.oauth.exchange: sessions revoked since the callback',
				);
				throw new AppError(enum$error.key.INVALID_TOKEN);
			}
			const claimed = await service$cache.pop(__exchangeKey(code), tx);
			if (!claimed) return null;
			const issued = await service$session.issue(user, meta, undefined, tx);
			const used: UsedCode = {
				familyId: issued.fid,
				challenge: ticket.challenge,
			};
			await service$cache.set(
				__usedKey(code),
				JSON.stringify(used),
				config.ttl.OAUTH_CODE_USED,
				tx,
			);
			return issued.tokens;
		});
		if (!tokens) return __refuseExchange(code, verifier);

		log.info({ userId: user.id }, 'auth.oauth.exchange: session issued');
		return tokens;
	},
};

export const service$auth = { signin, password, oauth };
