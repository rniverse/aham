import { duration } from '@rniverse/utils/duration';
import { environment as env } from '@rniverse/utils/env';
import { boundedParseInt } from '@rniverse/utils/generic';

/** Both spellings are in use; either one means production. */
const PRODUCTION = new Set(['production', 'prod']);

function __isProduction(): boolean {
	return PRODUCTION.has(env.get('NODE_ENV', '').toLowerCase());
}

/**
 * Required in production; the dev default only keeps local dev zero-config.
 * `env.required(name, fallback)` alone never throws, so a missing production
 * value would silently fall back to a dev value.
 */
function __devDefault(name: string, fallback: string): string {
	if (__isProduction()) return env.required(name);
	return env.required(name, fallback);
}

/** A base64 PEM from env, required: a missing key fails at boot, not at first use. */
function __pem(name: string): string {
	return Buffer.from(env.required(name), 'base64').toString('utf-8');
}

/** A comma-separated env list, trimmed, blanks dropped. */
function __list(name: string, fallback: string): string[] {
	return env
		.get(name, fallback)
		.split(',')
		.map((s) => s.trim())
		.filter(Boolean);
}

const DAY = 24 * 60 * 60;

/** Old env names and what replaced them: a set one fails boot, never ignored. */
const RENAMED_ENV = [
	['INVITE_TOKEN_TTL', 'INVITE_TTL (same format, e.g. 1d)'],
	['REFRESH_TOKEN_TTL_DAYS', 'REFRESH_TOKEN_TTL (now with a unit, e.g. 30d)'],
] as const;

/** `<name>` as a compact duration, in seconds, refused outside the bounds. */
function __ttl(
	name: string,
	fallback: string,
	bounds: { min?: number; max?: number } = {},
): number {
	const seconds = duration.toSeconds(env.get(name, fallback));
	const { min = 1, max = Number.POSITIVE_INFINITY } = bounds;
	if (seconds < min)
		throw new Error(`${name}: ${seconds}s, must be >= ${min}s`);
	if (seconds > max)
		throw new Error(`${name}: ${seconds}s, must be <= ${max}s`);
	return seconds;
}

export const config = Object.freeze({
	get environment() {
		return env.get('NODE_ENV', 'development');
	},

	/** NODE_ENV is `production` or `prod`. */
	get isProduction() {
		return __isProduction();
	},

	// Every connection's client name (Postgres `application_name`) —
	// required, the connectors have no default.
	get appName() {
		return env.required('INSTANCE_NAME');
	},

	services: {
		notify: {
			get url() {
				return __devDefault('NOTIFY_SERVICE_URL', 'http://localhost:3001');
			},
			get health() {
				return env.get('NOTIFY_HEALTH_PATH', '/api/health/ready');
			},
		},
	},

	server: {
		get port() {
			return boundedParseInt(process.env.PORT, {
				min: 1,
				max: 65535,
				fallback: 3000,
			});
		},
		get host() {
			return env.get('HOST', '0.0.0.0');
		},
	},

	url: {
		get auth() {
			return __devDefault('AUTH_SERVICE_URL', 'http://localhost:3000');
		},
		get client() {
			return __devDefault('CLIENT_URL', 'http://localhost:5173');
		},
	},

	database: {
		get url() {
			return env.required('DATABASE_URL');
		},
	},

	cors: {
		/**
		 * Browser origins allowed to call aham. Production must name its list;
		 * `*` is refused there (see `validateConfig`). Outside production the
		 * default is CLIENT_URL's origin.
		 */
		get origins() {
			if (__isProduction())
				return __list('CORS_ORIGINS', env.required('CORS_ORIGINS'));
			return __list('CORS_ORIGINS', new URL(config.url.client).origin);
		},
	},

	jwt: {
		key: {
			get private() {
				return __pem('JWT_PRIVATE_KEY');
			},
			get public() {
				return __pem('JWT_PUBLIC_KEY');
			},
			get id() {
				return env.get('JWT_KEY_ID', 'auth-key-1');
			},
		},
	},

	google: {
		client: {
			get id() {
				return __devDefault('GOOGLE_CLIENT_ID', '');
			},
			get secret() {
				return __devDefault('GOOGLE_CLIENT_SECRET', '');
			},
		},
		get redirectURI() {
			return __devDefault('GOOGLE_REDIRECT_URI', '');
		},
	},

	oauth: {
		/**
		 * Origins a sign-in may send the browser back to (with its one-time
		 * exchange code). Default: the client app's own origin only.
		 */
		get redirectOrigins() {
			return __list(
				'OAUTH_REDIRECT_ORIGINS',
				new URL(config.url.client).origin,
			);
		},
		/** Per-call timeout for the provider's token and key endpoints. */
		get timeoutMs() {
			return boundedParseInt(process.env.OAUTH_TIMEOUT_MS, {
				min: 1_000,
				max: 60_000,
				fallback: 10_000,
			});
		},
	},

	// Every lifetime, in seconds, from a compact duration (`<integer><unit>`,
	// unit s m h d w y). `validateConfig` reads them all at boot.
	ttl: {
		get INVITE() {
			return __ttl('INVITE_TTL', '1d', { max: 90 * DAY });
		},
		get PASSWORD_RESET() {
			return __ttl('PASSWORD_RESET_TTL', '1h', { max: DAY });
		},
		get ACCESS_TOKEN() {
			return __ttl('ACCESS_TOKEN_TTL', '15m', { max: DAY / 2 });
		},
		get REFRESH_TOKEN() {
			return __ttl('REFRESH_TOKEN_TTL', '30d', { min: DAY, max: 90 * DAY });
		},
		// a blocked family must stay blocked until its last access token expires
		get FAMILY_BLOCKLIST() {
			return __ttl('FAMILY_BLOCKLIST_TTL', '1d', {
				min: config.ttl.ACCESS_TOKEN + 60,
				max: 90 * DAY,
			});
		},
		// time the user has to finish signing in at the provider
		get OAUTH_STATE() {
			return __ttl('OAUTH_STATE_TTL', '10m', { min: 60, max: 30 * 60 });
		},
		// time the client has to redeem the one-time code (RFC 6749 4.1.2)
		get OAUTH_CODE() {
			return __ttl('OAUTH_CODE_TTL', '60s', { min: 10, max: 10 * 60 });
		},
		// a used-code marker must outlive the code, or reuse goes unnoticed
		get OAUTH_CODE_USED() {
			return __ttl('OAUTH_CODE_USED_TTL', '10m', {
				min: config.ttl.OAUTH_CODE,
				max: DAY,
			});
		},
	},
});

/**
 * Read every setting once and fail fast, listing every problem, instead of
 * booting healthy and failing on the first request that needs a missing
 * value (an invite after its row was written, an OAuth callback whose error
 * handler itself throws). Called at the top of `init()`.
 */
export function validateConfig(): void {
	const problems: string[] = [];
	const check = (read: () => unknown) => {
		try {
			read();
		} catch (error) {
			problems.push(error instanceof Error ? error.message : String(error));
		}
	};
	const url = (name: string, read: () => string) =>
		check(() => {
			const value = read();
			if (!URL.canParse(value)) throw new Error(`${name} is not a URL`);
		});

	check(() => config.appName);
	check(() => config.database.url);
	check(() => config.jwt.key.private);
	check(() => config.jwt.key.public);
	for (const [old, next] of RENAMED_ENV) {
		check(() => {
			if (env.get(old, '') !== '') {
				throw new Error(`${old} was renamed to ${next}; remove ${old}`);
			}
		});
	}
	for (const name of Object.keys(config.ttl)) {
		check(() => config.ttl[name as keyof typeof config.ttl]);
	}
	url('AUTH_SERVICE_URL', () => config.url.auth);
	url('CLIENT_URL', () => config.url.client);
	url('NOTIFY_SERVICE_URL', () => config.services.notify.url);
	check(() => config.oauth.redirectOrigins);
	check(() => config.google.client.id);
	check(() => config.google.client.secret);
	if (config.isProduction) {
		url('GOOGLE_REDIRECT_URI', () => config.google.redirectURI);
	}

	check(() => {
		if (!config.isProduction || !config.cors.origins.includes('*')) return;
		throw new Error(
			'CORS_ORIGINS must list the client origins in production, not "*"',
		);
	});

	if (problems.length > 0) {
		throw new Error(`Invalid configuration:\n- ${problems.join('\n- ')}`);
	}
}
