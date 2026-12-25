import { config } from '@config';
import { Elysia } from '@rniverse/shared/elysia';
import { log } from '@rniverse/utils/logger';
import { schema$oauth } from '@schema/api/oauth.schema';
import { AppError, service$auth } from '@services';
import { metaOf, ok } from '@utils';

// A sign-in is bound to the client that started it by PKCE: `start` takes the
// client's code_challenge, `exchange` requires the matching code_verifier.
export const oauthAPI = new Elysia({ prefix: '/oauth' })
	.get(
		'/:provider/start',
		async ({ params, query }) => {
			const { url } = await service$auth.oauth.start(params.provider, {
				redirect: query.redirect,
				challenge: query.code_challenge,
			});
			return ok({ redirect: url });
		},
		schema$oauth.start,
	)
	.get(
		'/:provider/callback',
		async ({ params, query, redirect }) => {
			try {
				const result = await service$auth.oauth.callback(
					params.provider,
					query,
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
		async ({ body, request, server }) => {
			const data = await service$auth.oauth.exchange(
				{ code: body.code, verifier: body.code_verifier },
				metaOf(server, request),
			);
			return ok(data);
		},
		schema$oauth.exchange,
	);
