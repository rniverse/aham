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
	/** Whether the provider supports PKCE with S256 (RFC 7636). */
	pkce: boolean;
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
	/** `challenge` is the PKCE S256 challenge; ignored when `pkce` is off. */
	const start = (state: string, challenge?: string) => {
		const url = new URL(providerConfig.url.authorize);
		url.searchParams.set('client_id', providerConfig.client.id);
		url.searchParams.set('redirect_uri', providerConfig.url.redirect);
		url.searchParams.set('scope', providerConfig.scope);
		url.searchParams.set('response_type', 'code');
		url.searchParams.set('state', state);
		if (providerConfig.pkce && challenge) {
			url.searchParams.set('code_challenge', challenge);
			url.searchParams.set('code_challenge_method', 'S256');
		}
		return url.toString();
	};

	const exchange = async (code: string, verifier?: string) => {
		const params = new URLSearchParams({
			client_id: providerConfig.client.id,
			client_secret: providerConfig.client.secret,
			redirect_uri: providerConfig.url.redirect,
			grant_type: 'authorization_code',
			code,
		});
		if (providerConfig.pkce && verifier) params.set('code_verifier', verifier);
		const response = await fetch(providerConfig.url.token, {
			signal: AbortSignal.timeout(config.oauth.timeoutMs),
			method: 'POST',
			headers: {
				'content-type': 'application/x-www-form-urlencoded',
				accept: 'application/json',
			},
			body: params,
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

	const callback = async (code: string, verifier?: string) => {
		const token = await exchange(code, verifier);
		return profile(token.access_token);
	};

	return { pkce: providerConfig.pkce, start, exchange, profile, callback };
}

export const oauth$base = { create: createProvider };
