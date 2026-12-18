import { config } from '@config';
import { Elysia } from '@rniverse/shared/elysia';
import { log } from '@rniverse/utils/logger';
import { schema$oauth } from '@schema/api/oauth.schema';
import { AppError, service$auth } from '@services';
import { metaOf, ok } from '@utils';

/**
 * Binds an OAuth `state` to the browser that started the flow: set at
 * /start, required (and cleared) at the callback. HttpOnly so page scripts
 * can't read it; SameSite=Lax so it rides along on the provider's top-level
 * redirect back; Secure everywhere but the test environment.
 */
const STATE_COOKIE = 'aham_oauth_state';
const STATE_COOKIE_PATH = '/api/oauth';
const STATE_COOKIE_MAX_AGE_SECONDS = 60 * 10; // matches the state's cache TTL

export const oauthAPI = new Elysia({ prefix: '/oauth' })
	.get(
		'/:provider/start',
		async ({ params, query, cookie }) => {
			const { url, state } = await service$auth.oauth.start(
				params.provider,
				query.redirect,
			);
			cookie[STATE_COOKIE].set({
				value: state,
				httpOnly: true,
				secure: config.environment !== 'test',
				sameSite: 'lax',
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
			const binding = cookie[STATE_COOKIE].value;
			// One attempt per cookie, whatever the outcome.
			cookie[STATE_COOKIE].remove();
			try {
				const result = await service$auth.oauth.callback(
					params.provider,
					{
						code: query.code,
						state: query.state,
						error: query.error,
						binding: typeof binding === 'string' ? binding : undefined,
					},
					metaOf(server, request),
				);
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
		async ({ body }) => {
			const data = await service$auth.oauth.exchange(body.code);
			return ok(data);
		},
		schema$oauth.exchange,
	);
