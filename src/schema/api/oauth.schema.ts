import { t } from '@rniverse/utils/valibot'; // = valibot

export const schema$oauth = {
	start: {
		params: t.object({ provider: t.string() }),
		query: t.object({ redirect: t.optional(t.string()) }),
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
		body: t.object({ code: t.string() }),
	},
};
