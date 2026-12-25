import { config } from '@config';
import { pg } from '@connections';
import { invites } from '@db/schema';
import { AppError, enum$error } from '@enums/errors.enum';
import { and, eq, gt, lte } from '@rniverse/connectors/drizzle';
import { date } from '@rniverse/utils/datetime';
import { ulid } from '@rniverse/utils/id';
import { log } from '@rniverse/utils/logger';
import { password as utils$password } from '@rniverse/utils/password';
import type { RequestMeta } from '@utils';
import { utils$token } from '@utils/token.util';
import { service$notify } from './notify.service';
import { service$session } from './session.service';
import { service$user, uniqueViolation } from './user.service';

// --- create -----------------------------------------------------------

/** Partial unique index: at most one pending invite per address. */
const PENDING_INVITE_INDEX = 'invites_email_pending_unique';

/**
 * Always answers the same way whatever the address's state, so this public
 * route can't be used to probe for accounts: an existing account gets no
 * invite (and no email), an address with a pending invite gets no second
 * one (and no second email), and the caller sees the usual response either
 * way. A 409 for a pending invite only, asked twice, told an unknown
 * address (200 then 409) from a registered one (200 then 200).
 */
async function create(input: { email: string; invitedBy: string | null }) {
	const client = pg();
	const expiresAt = date().add(config.ttl.INVITE, 'second').toDate();

	const user = await service$user.find({ email: input.email });
	if (user) {
		log.info('invite.create: address already has an account, nothing sent');
		return { email: input.email, expiresAt };
	}

	// A pending invite past its expiry no longer counts: retire it so the
	// partial unique index lets a fresh one in.
	const now = new Date();
	await client
		.update(invites)
		.set({ status: 'expired' })
		.where(
			and(
				eq(invites.email, input.email),
				eq(invites.status, 'pending'),
				lte(invites.expires_at, now),
			),
		);

	const rawToken = utils$token.random();
	const tokenHash = await utils$token.digest(rawToken);
	// The unique index, not a read first, decides between concurrent invites
	// for one address: a read let all of them through. The losers (and a
	// repeat request while an invite is pending) send nothing.
	const [invite] = await client
		.insert(invites)
		.values({
			id: ulid.generate(),
			email: input.email,
			token_hash: tokenHash,
			invited_by: input.invitedBy,
			status: 'pending',
			expires_at: expiresAt,
			created_at: now,
		})
		.returning()
		.catch((error: unknown) => {
			if (uniqueViolation(error) === PENDING_INVITE_INDEX) return [];
			throw error;
		});
	if (!invite) {
		log.info('invite.create: an invite is already pending, nothing sent');
		return { email: input.email, expiresAt };
	}

	const link = new URL(config.url.client);
	link.searchParams.set('token', rawToken);
	try {
		await service$notify.send({
			to: invite.email,
			subject: "You've been invited",
			html: `<p>You've been invited to join. <a href="${link}">Accept your invite</a></p>`,
		});
		log.info({ inviteId: invite.id }, 'invite.create: sent');
	} catch (error) {
		// Nobody has the token, so the row is dead weight that would silently
		// swallow every retry until it expires: drop it. The caller gets the usual
		// answer — a 502 here, but not for a registered address, would tell
		// which addresses have accounts whenever notify is down.
		await client.delete(invites).where(eq(invites.id, invite.id));
		log.error(
			{ inviteId: invite.id, err: error },
			'invite.create: send failed, invite dropped',
		);
	}

	return { email: invite.email, expiresAt: invite.expires_at };
}

// --- accept (completes signup) --------------------------------------

async function accept(
	input: {
		token: string;
		name: string;
		username?: string;
		password: string;
	},
	meta: RequestMeta = {},
) {
	const client = pg();
	const tokenHash = await utils$token.digest(input.token);

	// Check the token before hashing: argon2 is deliberately expensive, and
	// hashing first let any garbage token cost the server a full hash.
	const [usable] = await client
		.select({ id: invites.id })
		.from(invites)
		.where(
			and(
				eq(invites.token_hash, tokenHash),
				eq(invites.status, 'pending'),
				gt(invites.expires_at, new Date()),
			),
		)
		.limit(1);
	if (!usable) throw new AppError(enum$error.key.INVITE_TOKEN_INVALID);

	const hash = await utils$password.hash(input.password);

	// Claim the invite and create the user in one transaction: the conditional
	// UPDATE lets exactly one of two concurrent accepts through, and a taken
	// email or username (unique constraints) rolls the claim back.
	const { invite, user } = await client
		.transaction(async (tx) => {
			const now = new Date();
			const [claimed] = await tx
				.update(invites)
				.set({ status: 'accepted', accepted_at: now })
				.where(
					and(
						eq(invites.token_hash, tokenHash),
						eq(invites.status, 'pending'),
						gt(invites.expires_at, now),
					),
				)
				.returning();
			if (!claimed) throw new AppError(enum$error.key.INVITE_TOKEN_INVALID);

			const created = await service$user.create(
				{
					email: claimed.email,
					name: input.name,
					username: input.username ?? null,
					hash,
					emailVerifiedAt: now, // the invite link proved inbox control
				},
				tx,
			);
			await tx
				.update(invites)
				.set({ user_id: created.id })
				.where(eq(invites.id, claimed.id));
			return { invite: claimed, user: created };
		})
		.catch(async (error: unknown) => {
			// The account was created another way (e.g. OAuth) after the invite
			// went out: the invite is dead.
			if (
				error instanceof AppError &&
				error.key === enum$error.key.EMAIL_ALREADY_EXISTS
			) {
				await __expireByToken(tokenHash);
			}
			throw error;
		});

	const { tokens } = await service$session.issue(user, meta); // auto-issue
	log.info(
		{ userId: user.id, inviteId: invite.id },
		'invite.accept: user created',
	);
	return tokens;
}

async function __expireByToken(tokenHash: string) {
	await pg()
		.update(invites)
		.set({ status: 'expired' })
		.where(
			and(eq(invites.token_hash, tokenHash), eq(invites.status, 'pending')),
		);
}

// --- revoke ---------------------------------------------------------

async function revoke(input: { email: string; invitedBy: string }) {
	const client = pg();
	const [row] = await client
		.update(invites)
		.set({ status: 'revoked' })
		.where(
			and(
				eq(invites.email, input.email),
				eq(invites.invited_by, input.invitedBy),
				eq(invites.status, 'pending'),
			),
		)
		.returning();

	// no row ⇒ not found, not the owner, or not pending — don't disclose which
	if (!row) throw new AppError(enum$error.key.NOT_FOUND);
	log.info({ inviteId: row.id }, 'invite.revoke: revoked');
	return row;
}

// --- expirePending (called when an account appears another way) -----

async function expirePending(
	email: string,
	client: Pick<ReturnType<typeof pg>, 'update'> = pg(),
) {
	await client
		.update(invites)
		.set({ status: 'expired' })
		.where(and(eq(invites.email, email), eq(invites.status, 'pending')));
}

export const service$invite = { create, accept, revoke, expirePending };
