import { afterEach, describe, expect, it } from 'bun:test';
import { config, validateConfig } from '@config';

const saved = { ...process.env };

/** Run with these env changes (`undefined` unsets), then restore. */
function withEnv(changes: Record<string, string | undefined>) {
	for (const [name, value] of Object.entries(changes)) {
		if (value === undefined) delete process.env[name];
		else process.env[name] = value;
	}
}

afterEach(() => {
	for (const name of Object.keys(process.env)) {
		if (!(name in saved)) delete process.env[name];
	}
	Object.assign(process.env, saved);
});

/** Everything production needs, valid. */
const PRODUCTION_ENV = {
	NODE_ENV: 'production',
	AUTH_SERVICE_URL: 'https://auth.example.com',
	CLIENT_URL: 'https://app.example.com',
	NOTIFY_SERVICE_URL: 'https://notify.internal',
	CORS_ORIGINS: 'https://app.example.com',
	GOOGLE_CLIENT_ID: 'id',
	GOOGLE_CLIENT_SECRET: 'secret',
	GOOGLE_REDIRECT_URI: 'https://auth.example.com/api/oauth/google/callback',
};

describe('validateConfig (boot-time check)', () => {
	it('passes with a complete production environment', () => {
		withEnv(PRODUCTION_ENV);
		expect(() => validateConfig()).not.toThrow();
	});

	for (const spelling of ['production', 'prod', 'PROD']) {
		it(`NODE_ENV=${spelling} counts as production: a missing CLIENT_URL fails boot`, () => {
			withEnv({ ...PRODUCTION_ENV, NODE_ENV: spelling, CLIENT_URL: undefined });
			expect(config.isProduction).toBe(true);
			expect(() => validateConfig()).toThrow(/CLIENT_URL/);
		});
	}

	it('production has no "*" CORS default: CORS_ORIGINS is required', () => {
		withEnv({ ...PRODUCTION_ENV, CORS_ORIGINS: undefined });
		expect(() => validateConfig()).toThrow(/CORS_ORIGINS/);
	});

	it('production requires the Google OAuth settings', () => {
		withEnv({ ...PRODUCTION_ENV, GOOGLE_CLIENT_SECRET: undefined });
		expect(() => validateConfig()).toThrow(/GOOGLE_CLIENT_SECRET/);
	});

	it('lists every problem at once', () => {
		withEnv({
			...PRODUCTION_ENV,
			CLIENT_URL: undefined,
			NOTIFY_SERVICE_URL: undefined,
		});
		expect(() => validateConfig()).toThrow(
			/CLIENT_URL[\s\S]*NOTIFY_SERVICE_URL/,
		);
	});

	it('rejects a CLIENT_URL that is not a URL', () => {
		withEnv({ ...PRODUCTION_ENV, CLIENT_URL: 'app.example.com' });
		expect(() => validateConfig()).toThrow(/CLIENT_URL is not a URL/);
	});

	it('outside production the dev defaults still apply', () => {
		withEnv({
			NODE_ENV: 'development',
			CLIENT_URL: undefined,
			CORS_ORIGINS: undefined,
		});
		expect(() => validateConfig()).not.toThrow();
		// CLIENT_URL's origin, not "*"
		expect(config.cors.origins).toEqual(['http://localhost:5173']);
	});

	it('the dev CORS default follows CLIENT_URL', () => {
		withEnv({
			NODE_ENV: 'development',
			CLIENT_URL: 'http://app.localhost:8080/sign-in',
			CORS_ORIGINS: undefined,
		});
		expect(config.cors.origins).toEqual(['http://app.localhost:8080']);
	});

	it('CORS_ORIGINS="*" fails boot in production (any site could call aham)', () => {
		withEnv({ ...PRODUCTION_ENV, CORS_ORIGINS: '*' });
		expect(() => validateConfig()).toThrow(/CORS_ORIGINS[\s\S]*"\*"/);
		withEnv({ ...PRODUCTION_ENV, CORS_ORIGINS: 'https://app.example.com, *' });
		expect(() => validateConfig()).toThrow(/CORS_ORIGINS/);
	});

	for (const [old, next] of [
		['INVITE_TOKEN_TTL', 'INVITE_TTL'],
		['REFRESH_TOKEN_TTL_DAYS', 'REFRESH_TOKEN_TTL'],
	]) {
		it(`the renamed ${old} fails boot instead of being ignored`, () => {
			withEnv({ [old]: '7' });
			expect(() => validateConfig()).toThrow(
				new RegExp(`${old} was renamed to ${next}`),
			);
		});
	}

	for (const [name, value] of [
		['INVITE_TTL', 'soon'],
		['REFRESH_TOKEN_TTL', '1h'],
		['FAMILY_BLOCKLIST_TTL', '1m'],
		['OAUTH_CODE_TTL', '1h'],
	]) {
		it(`rejects ${name}=${value} at boot`, () => {
			withEnv({ [name]: value });
			expect(() => validateConfig()).toThrow(/Invalid configuration/);
		});
	}

	it('reads the lifetimes in seconds', () => {
		withEnv({ REFRESH_TOKEN_TTL: '3d', INVITE_TTL: '2h' });
		expect(config.ttl.REFRESH_TOKEN).toBe(259_200);
		expect(config.ttl.INVITE).toBe(7_200);
	});

	it('an explicit CORS_ORIGINS="*" outside production still boots', () => {
		withEnv({ NODE_ENV: 'development', CORS_ORIGINS: '*' });
		expect(() => validateConfig()).not.toThrow();
		expect(config.cors.origins).toEqual(['*']);
	});
});
