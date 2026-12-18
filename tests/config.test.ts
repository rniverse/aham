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
		expect(config.cors.origins).toEqual(['*']);
	});
});
