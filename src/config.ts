import { duration } from '@rniverse/utils/duration';
import { environment as env } from '@rniverse/utils/env';
import { boundedParseInt } from '@rniverse/utils/generic';
import { log } from '@rniverse/utils/logger';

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
		 * Origins allowed to call with credentials (the OAuth cookies need
		 * them). Production must name its list, and `*` is refused there (see
		 * `validateConfig`): with `*` CORS can't allow credentials, so every
		 * sign-in would fail. Outside production the default is CLIENT_URL's
		 * origin, so the documented client flow works out of the box.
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
		ttl: {
			get accessToken() {
				return env.get('ACCESS_TOKEN_TTL', '15m');
			},
			get refreshToken() {
				return boundedParseInt(process.env.REFRESH_TOKEN_TTL_DAYS, {
					min: 1,
					max: 90,
					fallback: 30,
				});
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
		/** Per-call timeout for the provider's token and profile endpoints. */
		get timeoutMs() {
			return boundedParseInt(process.env.OAUTH_TIMEOUT_MS, {
				min: 1_000,
				max: 60_000,
				fallback: 10_000,
			});
		},
	},

	invite: {
		// seconds — parsed from a compact duration string (default 1 day)
		get ttl() {
			return duration.toSeconds(env.get('INVITE_TOKEN_TTL', '1d'));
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
	check(() => duration.toSeconds(config.jwt.ttl.accessToken));
	check(() => config.invite.ttl);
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
		const origins = config.cors.origins;
		if (!origins.includes('*')) return;
		// `*` means no credentials (see api/index.ts), and the OAuth cookies
		// can't ride without them: /start's cookie is never stored, and every
		// callback fails OAUTH_STATE_MISMATCH. Fail boot instead.
		if (config.isProduction) {
			throw new Error(
				'CORS_ORIGINS must list the client origins in production, not "*" (OAuth sign-in needs credentialed requests)',
			);
		}
		log.warn(
			'config: CORS_ORIGINS is "*" — credentialed calls (OAuth /start and /exchange) will fail cross-origin',
		);
	});

	if (problems.length > 0) {
		throw new Error(`Invalid configuration:\n- ${problems.join('\n- ')}`);
	}
}
