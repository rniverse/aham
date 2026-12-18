import { config } from '@config';
import { pg } from '@connections';
import { refresh_tokens } from '@db/schema';
import { AppError, enum$error } from '@enums/errors.enum';
import { and, eq, gt, isNull } from '@rniverse/connectors/drizzle';
import { date } from '@rniverse/utils/datetime';
import { ulid } from '@rniverse/utils/id';
import { log } from '@rniverse/utils/logger';
import type { RequestMeta } from '@utils';
import { utils$token } from '@utils/token.util';
import { service$blocklist } from './blocklist.service';

type SessionUser = { id: string };

// A stolen family is blocked for a day — comfortably longer than any
// already-issued 15-minute access token (spec §6).
const FAMILY_BLOCK_TTL_SECONDS = 60 * 60 * 24;

async function issue(
	user: SessionUser,
	meta: RequestMeta = {},
	familyId?: string,
) {
	const client = pg();
	const fid = familyId ?? ulid.generate();
	const rawToken = utils$token.random();
	const tokenHash = await utils$token.digest(rawToken);
	const id = ulid.generate();

	await client.insert(refresh_tokens).values({
		id,
		user_id: user.id,
		token_hash: tokenHash,
		family_id: fid,
		user_agent: meta.userAgent ?? null,
		ip: meta.ip ?? null,
		expires_at: date().add(config.jwt.ttl.refreshToken, 'day').toDate(),
		created_at: new Date(),
	});

	const accessToken = await utils$token.sign({ sub: user.id, fid });
	// `id` is the refresh-token row PK — internal, for the rotation chain only.
	// `tokens` is the client-facing shape.
	return { id, tokens: { accessToken, refreshToken: rawToken } };
}

async function refresh(rawToken: string, meta: RequestMeta = {}) {
	const client = pg();
	const tokenHash = await utils$token.digest(rawToken);
	const now = new Date();

	// Claim the token in one statement: of two concurrent refreshes with the
	// same token only one gets the row back. Reading first and revoking later
	// let both succeed and fork the family into two live tokens.
	const [claimed] = await client
		.update(refresh_tokens)
		.set({ revoked_at: now })
		.where(
			and(
				eq(refresh_tokens.token_hash, tokenHash),
				isNull(refresh_tokens.revoked_at),
				gt(refresh_tokens.expires_at, now),
			),
		)
		.returning();

	if (!claimed) {
		await __rejectRefresh(tokenHash);
		throw new AppError(enum$error.key.INVALID_TOKEN);
	}

	const issued = await issue({ id: claimed.user_id }, meta, claimed.family_id);
	await client
		.update(refresh_tokens)
		.set({ replaced_by: issued.id })
		.where(eq(refresh_tokens.id, claimed.id));

	log.info(
		{ userId: claimed.user_id, familyId: claimed.family_id },
		'session.refresh: rotated',
	);
	return issued.tokens;
}

/**
 * Why a refresh token couldn't be claimed. Unknown or expired: just invalid.
 * Already rotated out: presenting it again means a client retry gone wrong
 * or a stolen copy racing the real one, so kill the whole family rather
 * than guess which.
 */
async function __rejectRefresh(tokenHash: string) {
	const client = pg();
	const [row] = await client
		.select()
		.from(refresh_tokens)
		.where(eq(refresh_tokens.token_hash, tokenHash))
		.limit(1);
	if (!row?.revoked_at) return;

	log.warn(
		{ familyId: row.family_id, userId: row.user_id },
		'session.refresh: reused revoked token — family blocked',
	);
	await revokeFamily(row.family_id);
	await service$blocklist.family.add(row.family_id, FAMILY_BLOCK_TTL_SECONDS);
}

async function revoke(rawToken: string) {
	const client = pg();
	const tokenHash = await utils$token.digest(rawToken);
	await client
		.update(refresh_tokens)
		.set({ revoked_at: new Date() })
		.where(eq(refresh_tokens.token_hash, tokenHash));
	log.info('session.revoke: token revoked');
}

async function revokeFamily(familyId: string) {
	const client = pg();
	await client
		.update(refresh_tokens)
		.set({ revoked_at: new Date() })
		.where(
			and(
				eq(refresh_tokens.family_id, familyId),
				isNull(refresh_tokens.revoked_at),
			),
		);
	log.info({ familyId }, 'session.revoke: family revoked');
}

async function revokeAllForUser(userId: string) {
	const client = pg();
	await client
		.update(refresh_tokens)
		.set({ revoked_at: new Date() })
		.where(
			and(
				eq(refresh_tokens.user_id, userId),
				isNull(refresh_tokens.revoked_at),
			),
		);
	log.info({ userId }, 'session.revoke: all sessions revoked');
}

export const service$session = {
	issue,
	refresh,
	revoke: {
		token: revoke,
		family: revokeFamily,
		user: revokeAllForUser,
	},
};
