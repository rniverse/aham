import { pg } from '@connections';
import { cache_entries } from '@db/schema';
import { and, eq, gt, inArray, lte } from '@rniverse/connectors/drizzle';
import { log } from '@rniverse/utils/logger';

/** The client, or a transaction, that a write joins. */
type Executor = Pick<ReturnType<typeof pg>, 'select' | 'insert' | 'delete'>;

async function get(key: string, client: Executor = pg()) {
	const [row] = await client
		.select()
		.from(cache_entries)
		.where(
			and(eq(cache_entries.key, key), gt(cache_entries.expires_at, new Date())),
		)
		.limit(1);
	return row ? row.value : null;
}

async function set(
	key: string,
	value: string,
	ttlSeconds: number,
	client: Executor = pg(),
) {
	const expires_at = new Date(Date.now() + ttlSeconds * 1000);
	await client
		.insert(cache_entries)
		.values({ key, value, expires_at })
		.onConflictDoUpdate({
			target: cache_entries.key,
			set: { value, expires_at },
		});
}

/** Rows a single sweep deletes at most, so one request never does a big delete. */
const SWEEP_BATCH = 100;

/**
 * Delete up to `SWEEP_BATCH` expired rows. Reads already ignore expired
 * rows; this keeps the table from growing without bound (unredeemed OAuth
 * states and exchange codes, lapsed blocklist entries).
 */
async function sweep() {
	const client = pg();
	const expired = client
		.select({ key: cache_entries.key })
		.from(cache_entries)
		.where(lte(cache_entries.expires_at, new Date()))
		.limit(SWEEP_BATCH);
	await client.delete(cache_entries).where(inArray(cache_entries.key, expired));
}

// Inserts only if the key doesn't already exist — returns true on success,
// false on collision. Use for single-use codes where a silent overwrite would
// invalidate another in-flight entry. Every insert also sweeps a batch of
// expired rows, so the table's size tracks live entries, not total traffic.
async function acquire(key: string, value: string, ttlSeconds: number) {
	const client = pg();
	// Housekeeping only: a failed sweep must not fail the write it rides on
	// (every /start and callback would 500 on, say, a lock timeout).
	await service$cache
		.sweep()
		.catch((err: unknown) => log.warn({ err }, 'cache.sweep: failed, skipped'));
	const expires_at = new Date(Date.now() + ttlSeconds * 1000);
	const [row] = await client
		.insert(cache_entries)
		.values({ key, value, expires_at })
		.onConflictDoNothing()
		.returning();
	return !!row;
}

// Atomically deletes and returns a non-expired entry — one round trip vs. get + del.
async function pop(key: string, client: Executor = pg()) {
	const [row] = await client
		.delete(cache_entries)
		.where(
			and(eq(cache_entries.key, key), gt(cache_entries.expires_at, new Date())),
		)
		.returning();
	return row ? row.value : null;
}

export const service$cache = { get, set, acquire, pop, sweep };
