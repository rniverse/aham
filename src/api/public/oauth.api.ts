import { config } from '@config';
import { Elysia } from '@rniverse/shared/elysia';
import { log } from '@rniverse/utils/logger';
import { schema$oauth } from '@schema/api/oauth.schema';
import { AppError, service$auth } from '@services';
import { metaOf, ok } from '@utils';

/**
 * Two HttpOnly, SameSite=Lax cookies bind a sign-in to the browser that
 * started it:
 * - `aham_oauth_state`, set at /start and required (and cleared) at the
 *   callback: the callback only accepts the state this browser was given.
 * - `aham_oauth_exchange`, set by the callback alongside the one-time code
 *   and required (and cleared) at /exchange: the code only works in the
 *   browser it was issued to, so an attacker can't hand a victim a code from
 *   the attacker's own sign-in.
 * Lax lets the first ride along on the provider's top-level redirect back,
 * and the second on the client's same-site `fetch(…, { credentials:
 * 'include' })`. Both are Secure when AUTH_SERVICE_URL is https.
 */
const STATE_COOKIE = 'aham_oauth_state';
const STATE_COOKIE_PATH = '/api/oauth';
const STATE_COOKIE_MAX_AGE_SECONDS = 60 * 10; // matches the state's cache TTL
const EXCHANGE_COOKIE = 'aham_oauth_exchange';
const EXCHANGE_COOKIE_PATH = '/api/oauth/exchange';
const EXCHANGE_COOKIE_MAX_AGE_SECONDS = 60; // matches the code's cache TTL

/** Cookie attributes shared by both cookies; Secure follows the scheme. */
const __cookieBase = () => ({
	httpOnly: true,
	secure: new URL(config.url.auth).protocol === 'https:',
	sameSite: 'lax' as const,
});

/**
 * An expired, empty cookie with the same path it was set with: a plain
 * `remove()` sends `Path=/`, which doesn't match and clears nothing.
 */
const __cleared = (path: string) => ({
	...__cookieBase(),
	value: '',
	path,
	maxAge: 0,
});

const __value = (raw: unknown) =>
	typeof raw === 'string' && raw !== '' ? raw : undefined;

export const oauthAPI = new Elysia({ prefix: '/oauth' })
	.get(
		'/:provider/start',
		async ({ params, query, cookie }) => {
			const { url, state } = await service$auth.oauth.start(
				params.provider,
				query.redirect,
			);
			cookie[STATE_COOKIE].set({
				...__cookieBase(),
				value: state,
				path: STATE_COOKIE_PATH,
				maxAge: STATE_COOKIE_MAX_AGE_SECONDS,
			});
			return ok({ redirect: url });
		},
		schema$oauth.start,
	)
	.get(
		'/:provider/callback',
		async ({ params, query, cookie, request, server, redirect }) => {
			const binding = __value(cookie[STATE_COOKIE].value);
			// One attempt per cookie, whatever the outcome.
			cookie[STATE_COOKIE].set(__cleared(STATE_COOKIE_PATH));
			try {
				const result = await service$auth.oauth.callback(
					params.provider,
					{
						code: query.code,
						state: query.state,
						error: query.error,
						binding,
					},
					metaOf(server, request),
				);
				cookie[EXCHANGE_COOKIE].set({
					...__cookieBase(),
					value: result.binding,
					path: EXCHANGE_COOKIE_PATH,
					maxAge: EXCHANGE_COOKIE_MAX_AGE_SECONDS,
				});
				const base = result.redirect ?? config.url.client;
				const url = new URL(base);
				url.searchParams.set('code', result.code);
				return redirect(url.toString());
			} catch (err) {
				if (!(err instanceof AppError)) {
					log.error({ err }, 'oauth.callback: unexpected failure');
				}
				const url = new URL(config.url.client);
				url.searchParams.set(
					'error',
					err instanceof AppError ? err.key : 'INTERNAL_ERROR',
				);
				return redirect(url.toString());
			}
		},
		schema$oauth.callback,
	)
	.post(
		'/exchange',
		async ({ body, cookie }) => {
			const binding = __value(cookie[EXCHANGE_COOKIE].value);
			// One attempt per cookie, whatever the outcome.
			cookie[EXCHANGE_COOKIE].set(__cleared(EXCHANGE_COOKIE_PATH));
			const data = await service$auth.oauth.exchange(body.code, binding);
			return ok(data);
		},
		schema$oauth.exchange,
	);
