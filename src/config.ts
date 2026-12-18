import { duration } from '@rniverse/utils/duration';
import { environment as env } from '@rniverse/utils/env';
import { boundedParseInt } from '@rniverse/utils/generic';

const PRODUCTION = 'production';

/**
 * Required in production; the localhost default only keeps local dev
 * zero-config. `env.required(name, fallback)` alone never throws, so a
 * missing production value would silently point at localhost.
 */
function __devDefault(name: string, fallback: string): string {
	if (env.get('NODE_ENV') === PRODUCTION) return env.required(name);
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
		get origins() {
			return __list('CORS_ORIGINS', '*');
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
				return env.get('GOOGLE_CLIENT_ID', '');
			},
			get secret() {
				return env.get('GOOGLE_CLIENT_SECRET', '');
			},
		},
		get redirectURI() {
			return env.get('GOOGLE_REDIRECT_URI', '');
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
