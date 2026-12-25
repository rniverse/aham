import { t } from '@rniverse/utils/valibot'; // = valibot

// RFC 7636: a challenge is a base64url SHA-256 digest, a verifier 43-128
// unreserved characters. S256 only; an omitted method means S256.
const challenge = t.pipe(t.string(), t.regex(/^[A-Za-z0-9_-]{43}$/));
const verifier = t.pipe(t.string(), t.regex(/^[A-Za-z0-9._~-]{43,128}$/));

export const schema$oauth = {
	start: {
		params: t.object({ provider: t.string() }),
		query: t.object({
			redirect: t.optional(t.string()),
			code_challenge: challenge,
			code_challenge_method: t.optional(t.literal('S256')),
		}),
	},
	callback: {
		params: t.object({ provider: t.string() }),
		// All optional: a provider error (e.g. the user cancelled) arrives as
		// `?error=access_denied&state=…` with no code, and a malformed callback
		// still has to land the browser back on the client with an error.
		query: t.object({
			code: t.optional(t.string()),
			state: t.optional(t.string()),
			error: t.optional(t.string()),
		}),
	},
	exchange: {
		body: t.object({ code: t.string(), code_verifier: verifier }),
	},
};
