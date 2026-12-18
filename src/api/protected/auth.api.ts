import { guard } from '@middlewares/auth.middleware';
import { Elysia } from '@rniverse/shared/elysia';
import { schema$auth } from '@schema/api/auth.schema';
import { service$auth, service$invite } from '@services';
import { ok, sanitize } from '@utils';

// `guard.base` here only types `user`; the parent mounts it too (deduped by name).
export const authAPI = new Elysia({ prefix: '/auth' })
	.use(guard.base)
	// strict verification (blocklist) for every route here: revoking an invite
	// and changing the password both act for the account and can't be undone.
	// It applies only to routes registered below this point.
	.use(guard.strict)
	.post(
		'/invite/revoke',
		async ({ body, user }) => {
			await service$invite.revoke({
				email: body.email,
				invitedBy: user.sub,
			});
			return ok();
		},
		{ body: schema$auth.invite.revoke },
	)
	.post(
		'/password/change',
		async ({ body, user }) => {
			const _user = await service$auth.password.change(
				user.sub,
				body.current,
				body.next,
			);
			return ok(sanitize(_user));
		},
		{ body: schema$auth.password.change },
	);
