import { enum$error } from '@enums/errors.enum';
import { guard } from '@middlewares/auth.middleware';
import { Elysia } from '@rniverse/shared/elysia';
import { schema$user } from '@schema/api/user.schema';
import { AppError, service$user } from '@services';
import { ok, sanitize } from '@utils';

// `guard.base` is also mounted by the parent; Elysia dedupes it by name. Using
// it here types `user` for these handlers (without it the routes don't typecheck).
export const userAPI = new Elysia({ prefix: '/user' })
	.use(guard.base)
	.get('/me', async ({ user }) => {
		const record = await service$user.find({ id: user.sub });
		if (!record) throw new AppError(enum$error.key.NOT_FOUND);
		return ok(sanitize(record));
	})
	// Irreversible (a username is set once): strict, so a token from a revoked
	// or stolen session is refused. Applies only to routes registered below.
	.use(guard.strict)
	.post(
		'/change/username',
		async ({ body, user }) => {
			const _user = await service$user.change.username(user.sub, body.username);
			return ok(sanitize(_user));
		},
		{ body: schema$user.username.change },
	);
