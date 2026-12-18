import { config } from '@config';
import { AppError, enum$error } from '@enums/errors.enum';
import { log } from '@rniverse/utils/logger';

type ProviderConfig = {
	url: {
		authorize: string;
		token: string;
		userinfo: string;
		redirect: string;
	};
	client: {
		id: string;
		secret: string;
	};
	scope: string;
	mapper: {
		profile: (raw: any) => {
			providerAccountId: string;
			email: string;
			emailVerified: boolean;
			name?: string;
			avatar?: string;
		};
	};
};

function createProvider(providerConfig: ProviderConfig) {
	const start = (state: string) => {
		const url = new URL(providerConfig.url.authorize);
		url.searchParams.set('client_id', providerConfig.client.id);
		url.searchParams.set('redirect_uri', providerConfig.url.redirect);
		url.searchParams.set('scope', providerConfig.scope);
		url.searchParams.set('response_type', 'code');
		url.searchParams.set('state', state);
		return url.toString();
	};

	const exchange = async (code: string) => {
		const response = await fetch(providerConfig.url.token, {
			signal: AbortSignal.timeout(config.oauth.timeoutMs),
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				accept: 'application/json',
			},
			body: new URLSearchParams({
				client_id: providerConfig.client.id,
				client_secret: providerConfig.client.secret,
				redirect_uri: providerConfig.url.redirect,
				grant_type: 'authorization_code',
				code,
			}),
		});
		if (!response.ok) {
			log.error(
				{ status: response.status },
				'oauth.exchange: token exchange failed',
			);
			throw new AppError(enum$error.key.OAUTH_TOKEN_EXCHANGE_FAILED);
		}
		const token = (await response.json()) as { access_token?: unknown };
		if (typeof token.access_token !== 'string') {
			log.error('oauth.exchange: no access_token in the response');
			throw new AppError(enum$error.key.OAUTH_TOKEN_EXCHANGE_FAILED);
		}
		return { access_token: token.access_token };
	};

	const profile = async (accessToken: string) => {
		const response = await fetch(providerConfig.url.userinfo, {
			signal: AbortSignal.timeout(config.oauth.timeoutMs),
			headers: { authorization: `Bearer ${accessToken}` },
		});
		if (!response.ok) {
			log.error(
				{ status: response.status },
				'oauth.profile: profile fetch failed',
			);
			throw new AppError(enum$error.key.OAUTH_PROFILE_FETCH_FAILED);
		}
		const raw = await response.json();
		return providerConfig.mapper.profile(raw);
	};

	const callback = async (code: string) => {
		const token = await exchange(code);
		return profile(token.access_token);
	};

	return { start, exchange, profile, callback };
}

export const oauth$base = { create: createProvider };
