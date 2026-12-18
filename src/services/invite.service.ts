import { config } from '@config';
import { pg } from '@connections';
import { invites } from '@db/schema';
import { AppError, enum$error } from '@enums/errors.enum';
import { and, desc, eq, gt } from '@rniverse/connectors/drizzle';
import { date } from '@rniverse/utils/datetime';
import { ulid } from '@rniverse/utils/id';
import { log } from '@rniverse/utils/logger';
import { password as utils$password } from '@rniverse/utils/password';
import type { RequestMeta } from '@utils';
import { utils$token } from '@utils/token.util';
import { service$notify } from './notify.service';
import { service$session } from './session.service';
import { service$user } from './user.service';

// --- create -----------------------------------------------------------

async function create(input: { email: string; invitedBy: string | null }) {
	const client = pg();

	const user = await service$user.find({ email: input.email });
	if (user) throw new AppError(enum$error.key.EMAIL_ALREADY_EXISTS);

	const [latest] = await client
		.select()
		.from(invites)
		.where(eq(invites.email, input.email))
		.orderBy(desc(invites.created_at))
		.limit(1);

	if (latest?.status === 'pending') {
		if (latest.expires_at > new Date()) {
			throw new AppError(enum$error.key.INVITE_ALREADY_PENDING);
		}
		// stale pending row — mark it expired, then issue a fresh one
		await client
			.update(invites)
			.set({ status: 'expired' })
			.where(eq(invites.id, latest.id));
	}

	const rawToken = utils$token.random();
	const tokenHash = await utils$token.digest(rawToken);
	const [invite] = await client
		.insert(invites)
		.values({
			id: ulid.generate(),
			email: input.email,
			token_hash: tokenHash,
			invited_by: input.invitedBy,
			status: 'pending',
			expires_at: date().add(config.invite.ttl, 'second').toDate(),
			created_at: new Date(),
		})
		.returning();

	const link = `${config.url.client}?token=${rawToken}`;
	await service$notify.send({
		to: invite.email,
		subject: "You've been invited",
		html: `<p>You've been invited to join. <a href="${link}">Accept your invite</a></p>`,
	});
	log.info({ inviteId: invite.id }, 'invite.create: sent');

	return invite;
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

async function expirePending(email: string) {
	const client = pg();
	await client
		.update(invites)
		.set({ status: 'expired' })
		.where(and(eq(invites.email, email), eq(invites.status, 'pending')));
}

export const service$invite = { create, accept, revoke, expirePending };
