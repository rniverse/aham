import { createHash, timingSafeEqual } from 'node:crypto';
import { config } from '@config';
import { randomToken, sha256hex } from '@rniverse/utils/crypto';
import { jose } from '@rniverse/utils/jose'; // the whole `jose` library, re-exported — no separate dependency needed

const privateKey = await jose.importPKCS8(config.jwt.key.private, 'RS256');
const publicKey = await jose.importSPKI(config.jwt.key.public, 'RS256');

export type AccessTokenPayload = {
	sub: string; // user id
	fid: string; // refresh-token family id, checked against the blocklist under strict verification
};

async function sign(payload: AccessTokenPayload) {
	const now = Math.floor(Date.now() / 1000);
	return new jose.SignJWT(payload)
		.setProtectedHeader({ alg: 'RS256', kid: config.jwt.key.id })
		.setIssuedAt(now)
		.setIssuer(config.url.auth)
		.setExpirationTime(now + config.ttl.ACCESS_TOKEN)
		.sign(privateKey);
}

async function jwks() {
	const jwk = await jose.exportJWK(publicKey);
	return {
		keys: [{ ...jwk, use: 'sig', alg: 'RS256', kid: config.jwt.key.id }],
	};
}

/**
 * A PKCE pair (RFC 7636, S256): the verifier stays server-side, the
 * challenge goes to the provider in the authorize URL.
 */
function pkce() {
	const verifier = randomToken(32); // base64url, 43 chars
	return { verifier, challenge: challenge(verifier) };
}

/** PKCE S256 (RFC 7636 4.2): base64url(sha256(verifier)), no padding. */
function challenge(verifier: string) {
	return createHash('sha256').update(verifier).digest('base64url');
}

/** Constant-time string equality (for comparing secrets such as `state`). */
function same(a: string, b: string) {
	const left = Buffer.from(a);
	const right = Buffer.from(b);
	return left.length === right.length && timingSafeEqual(left, right);
}

export const utils$token = {
	sign,
	jwks,
	pkce,
	challenge,
	same,
	random: randomToken,
	digest: sha256hex,
};
