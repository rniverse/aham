import { t } from '@rniverse/utils/valibot'; // = valibot
import {
	email,
	name,
	password,
	passwordAttempt,
	username,
} from '@schema/fields';

export const schema$auth = {
	invite: {
		create: t.object({ email }),
		revoke: t.object({ email }),
	},
	signup: t.object({
		token: t.string(),
		name,
		username: t.optional(username),
		password,
	}),
	signin: t.object({
		email,
		password: passwordAttempt, // no length rules on login, only NFC
	}),
	password: {
		forgot: t.object({ email }),
		reset: t.object({ token: t.string(), password }),
		change: t.object({
			current: passwordAttempt,
			next: password,
		}),
	},
};
