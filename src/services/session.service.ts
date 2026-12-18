import { config } from '@config';
import { pg } from '@connections';
import { refresh_tokens } from '@db/schema';
import { AppError, enum$error } from '@enums/errors.enum';
import { and, eq, gt, gte, isNull } from '@rniverse/connectors/drizzle';
import { date } from '@rniverse/utils/datetime';
import { duration } from '@rniverse/utils/duration';
import { ulid } from '@rniverse/utils/id';
import { log } from '@rniverse/utils/logger';
import type { RequestMeta } from '@utils';
import { utils$token } from '@utils/token.util';
import { service$blocklist } from './blocklist.service';
import { service$cache } from './cache.service';

type SessionUser = { id: string };
type Executor = Pick<ReturnType<typeof pg>, 'insert'>;

// A stolen family is blocked for a day — comfortably longer than any
// already-issued 15-minute access token (spec §6).
const FAMILY_BLOCK_TTL_SECONDS = 60 * 60 * 24;

/**
 * How long a just-rotated refresh token may be presented again without
 * counting as reuse. Two tabs of one browser refreshing with the same token
 * race: the loser finds the token already rotated, and killing the family
 * then logs the winner out too. Within this window, and only when the
 * caller looks like the one that won (same IP and User-Agent as the
 * replacement token's row), the loser just gets a 401 and the family lives.
 * Anyone else presenting it — a stolen copy that lost the race to the real
 * client, or the real client that lost it to a thief — kills the family.
 * This does not rescue a client whose own refresh response was dropped: it
 * still gets a 401 and must sign in again; it only keeps that from logging
 * out the other tabs.
 */
const REUSE_GRACE_MS = 30_000;

/**
 * How long a logout-everywhere is remembered for sign-ins already under
 * way: longer than an OAuth exchange code lives (60 s).
 */
const REVOKED_MARK_TTL_SECONDS = 60 * 5;

const __revokedKey = (userId: string) => `session:revoked:user:${userId}`;

/** Seconds an access token stays valid, plus a minute for clock skew. */
function __accessTokenWindowSeconds() {
	return duration.toSeconds(config.jwt.ttl.accessToken) + 60;
}

async function issue(
	user: SessionUser,
	meta: RequestMeta = {},
	familyId?: string,
	client: Executor = pg(),
) {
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
	const tokenHash = await utils$token.digest(rawToken);
	const now = new Date();

	// Claim, issue and link in one transaction. The conditional UPDATE lets
	// only one of two concurrent refreshes through; the other waits on the row
	// lock until this commits, so when it looks it sees `replaced_by` already
	// set and can tell a concurrent refresh from a replay.
	const rotated = await pg().transaction(async (tx) => {
		const [claimed] = await tx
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
		if (!claimed) return null;

		const issued = await issue(
			{ id: claimed.user_id },
			meta,
			claimed.family_id,
			tx,
		);
		await tx
			.update(refresh_tokens)
			.set({ replaced_by: issued.id })
			.where(eq(refresh_tokens.id, claimed.id));
		return { claimed, issued };
	});

	if (!rotated) {
		await __rejectRefresh(tokenHash, meta);
		throw new AppError(enum$error.key.INVALID_TOKEN);
	}

	log.info(
		{ userId: rotated.claimed.user_id, familyId: rotated.claimed.family_id },
		'session.refresh: rotated',
	);
	return rotated.issued.tokens;
}

/**
 * Why a refresh token couldn't be claimed. Unknown or expired: just invalid.
 * Rotated moments ago, by a request from the same IP and User-Agent as this
 * one: a concurrent refresh lost the race — invalid, family kept. Anything
 * else (rotated longer ago, rotated for another client, revoked outright):
 * presenting it again means a client retry gone wrong or a stolen copy
 * racing the real one, so kill the whole family rather than guess which.
 */
async function __rejectRefresh(tokenHash: string, meta: RequestMeta) {
	const client = pg();
	const [row] = await client
		.select()
		.from(refresh_tokens)
		.where(eq(refresh_tokens.token_hash, tokenHash))
		.limit(1);
	if (!row?.revoked_at) return;

	if (
		row.replaced_by &&
		Date.now() - row.revoked_at.getTime() < REUSE_GRACE_MS &&
		(await __sameClientAsReplacement(row.replaced_by, meta))
	) {
		log.info(
			{ familyId: row.family_id, userId: row.user_id },
			'session.refresh: token rotated moments ago (concurrent refresh) — family kept',
		);
		return;
	}

	log.warn(
		{ familyId: row.family_id, userId: row.user_id },
		'session.refresh: reused revoked token — family blocked',
	);
	await revokeFamily(row.family_id);
	await service$blocklist.family.add(row.family_id, FAMILY_BLOCK_TTL_SECONDS);
}

/**
 * True when `meta` names the same IP and User-Agent the replacement token
 * was issued to. Either one missing on both sides still counts as equal (a
 * test harness, or a proxy that hides the IP for everyone).
 */
async function __sameClientAsReplacement(
	replacementId: string,
	meta: RequestMeta,
) {
	const [replacement] = await pg()
		.select({ ip: refresh_tokens.ip, userAgent: refresh_tokens.user_agent })
		.from(refresh_tokens)
		.where(eq(refresh_tokens.id, replacementId))
		.limit(1);
	if (!replacement) return false;
	return (
		replacement.ip === (meta.ip ?? null) &&
		replacement.userAgent === (meta.userAgent ?? null)
	);
}

/**
 * Logout: end the session the token belongs to. Revokes its family's live
 * refresh token and blocklists the family, so access tokens already handed
 * out stop working on strict routes too.
 */
async function revoke(rawToken: string) {
	const client = pg();
	const tokenHash = await utils$token.digest(rawToken);
	const [row] = await client
		.select({ familyId: refresh_tokens.family_id })
		.from(refresh_tokens)
		.where(eq(refresh_tokens.token_hash, tokenHash))
		.limit(1);
	if (!row) return; // unknown token: nothing to end, still a success

	await revokeFamily(row.familyId);
	await service$blocklist.family.add(
		row.familyId,
		__accessTokenWindowSeconds(),
	);
	log.info({ familyId: row.familyId }, 'session.revoke: session ended');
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

/**
 * Logout everywhere: revoke every live refresh token of the user and
 * blocklist every family that could still have a live access token (any
 * family that minted one within the access-token lifetime). New sign-ins
 * start new families, so they are unaffected.
 */
async function revokeAllForUser(userId: string) {
	const client = pg();
	const now = new Date();
	await client
		.update(refresh_tokens)
		.set({ revoked_at: now })
		.where(
			and(
				eq(refresh_tokens.user_id, userId),
				isNull(refresh_tokens.revoked_at),
			),
		);

	// Sign-ins already under way (an OAuth code not yet exchanged) check this.
	await service$cache.set(
		__revokedKey(userId),
		String(now.getTime()),
		REVOKED_MARK_TTL_SECONDS,
	);

	const window = __accessTokenWindowSeconds();
	const since = new Date(now.getTime() - window * 1000);
	const families = await client
		.selectDistinct({ familyId: refresh_tokens.family_id })
		.from(refresh_tokens)
		.where(
			and(
				eq(refresh_tokens.user_id, userId),
				gte(refresh_tokens.created_at, since),
			),
		);
	await Promise.all(
		families.map(({ familyId }) =>
			service$blocklist.family.add(familyId, window),
		),
	);
	log.info(
		{ userId, families: families.length },
		'session.revoke: all sessions revoked',
	);
}

/**
 * True when every session of the user was revoked (logout everywhere) at or
 * after `since` (ms). Only remembered for a few minutes: meant for a
 * sign-in that started before the revoke and finishes after it.
 */
async function revokedSince(userId: string, since: number) {
	const mark = await service$cache.get(__revokedKey(userId));
	return mark !== null && Number(mark) >= since;
}

export const service$session = {
	issue,
	refresh,
	revokedSince,
	revoke: {
		token: revoke,
		family: revokeFamily,
		user: revokeAllForUser,
	},
};
