import { config } from '@config';
import { AppError, enum$error } from '@enums/errors.enum';
import { jose } from '@rniverse/utils/jose';
import { log } from '@rniverse/utils/logger';

export type Profile = {
	providerAccountId: string;
	email: string;
	emailVerified: boolean;
	name?: string;
};

type ProviderConfig = {
	url: {
		authorize: string;
		token: string;
		jwks: string;
		redirect: string;
	};
	issuers: string[];
	client: {
		id: string;
		secret: string;
	};
	/** Must include `openid`: the id_token is the only identity source. */
	scope: string;
	mapper: {
		profile: (claims: jose.JWTPayload) => Profile;
	};
};

/** Allowed clock difference between aham and the provider. */
const CLOCK_TOLERANCE_SECONDS = 30;

/** jose codes that mean the keys couldn't be fetched, not that the token is bad. */
const KEY_FETCH_CODES = new Set([
	'ERR_JOSE_GENERIC',
	'ERR_JWKS_TIMEOUT',
	'ERR_JWKS_INVALID',
]);

// OpenID Connect providers only. Both legs use PKCE (S256).
function createProvider(providerConfig: ProviderConfig) {
	const keys = jose.createRemoteJWKSet(new URL(providerConfig.url.jwks), {
		timeoutDuration: config.oauth.timeoutMs,
	});

	const start = (input: {
		state: string;
		nonce: string;
		challenge: string;
	}) => {
		const url = new URL(providerConfig.url.authorize);
		url.searchParams.set('client_id', providerConfig.client.id);
		url.searchParams.set('redirect_uri', providerConfig.url.redirect);
		url.searchParams.set('scope', providerConfig.scope);
		url.searchParams.set('response_type', 'code');
		url.searchParams.set('state', input.state);
		url.searchParams.set('nonce', input.nonce);
		url.searchParams.set('code_challenge', input.challenge);
		url.searchParams.set('code_challenge_method', 'S256');
		return url.toString();
	};

	/** The token endpoint's JSON; every way it can fail is one error. */
	const requestToken = async (code: string, verifier: string) => {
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
				code_verifier: verifier,
			}),
		});
		if (!response.ok) {
			log.error(
				{ status: response.status },
				'oauth.exchange: token exchange failed',
			);
			throw new AppError(enum$error.key.OAUTH_TOKEN_EXCHANGE_FAILED);
		}
		return (await response.json()) as { id_token?: unknown };
	};

	const exchange = async (code: string, verifier: string) => {
		const token = await requestToken(code, verifier).catch((err: unknown) => {
			if (err instanceof AppError) throw err;
			log.error({ err }, 'oauth.exchange: token endpoint unreachable');
			throw new AppError(enum$error.key.OAUTH_TOKEN_EXCHANGE_FAILED);
		});
		if (typeof token.id_token !== 'string') {
			log.error('oauth.exchange: no id_token in the response');
			throw new AppError(enum$error.key.OAUTH_ID_TOKEN_INVALID);
		}
		return token.id_token;
	};

	/** Signature, issuer, audience, expiry and nonce (OIDC Core 3.1.3.7). */
	const verify = async (idToken: string, nonce: string) => {
		try {
			const { payload } = await jose.jwtVerify(idToken, keys, {
				algorithms: ['RS256'],
				issuer: providerConfig.issuers,
				audience: providerConfig.client.id,
				requiredClaims: ['sub', 'exp', 'nonce'],
				clockTolerance: CLOCK_TOLERANCE_SECONDS,
			});
			if (payload.nonce !== nonce) {
				log.warn('oauth.verify: nonce mismatch');
				throw new AppError(enum$error.key.OAUTH_ID_TOKEN_INVALID);
			}
			if (!payload.sub) {
				log.warn('oauth.verify: empty sub');
				throw new AppError(enum$error.key.OAUTH_ID_TOKEN_INVALID);
			}
			// a token for several audiences must name us as its authorized party
			const isMulti = Array.isArray(payload.aud) && payload.aud.length > 1;
			const azp = payload.azp;
			const isOurs = azp === providerConfig.client.id;
			if ((isMulti || azp !== undefined) && !isOurs) {
				log.warn('oauth.verify: authorized party mismatch');
				throw new AppError(enum$error.key.OAUTH_ID_TOKEN_INVALID);
			}
			return payload;
		} catch (err) {
			if (err instanceof AppError) throw err;
			const isBadToken =
				err instanceof jose.errors.JOSEError && !KEY_FETCH_CODES.has(err.code);
			if (!isBadToken) {
				log.error({ err }, 'oauth.verify: provider keys unavailable');
				throw new AppError(enum$error.key.OAUTH_TOKEN_EXCHANGE_FAILED);
			}
			log.warn({ err }, 'oauth.verify: id_token rejected');
			throw new AppError(enum$error.key.OAUTH_ID_TOKEN_INVALID);
		}
	};

	const callback = async (input: {
		code: string;
		verifier: string;
		nonce: string;
	}) => {
		const idToken = await exchange(input.code, input.verifier);
		const claims = await verify(idToken, input.nonce);
		return providerConfig.mapper.profile(claims);
	};

	return { start, callback };
}

export const oauth$base = { create: createProvider };
