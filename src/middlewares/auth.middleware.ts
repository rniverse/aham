import { config } from '@config';
import { AppError, enum$error } from '@enums/errors.enum';
import { createAuth } from '@rniverse/shared/auth';
import { middleware } from '@rniverse/shared/elysia';
import { service$blocklist } from '@services/blocklist.service';
import type { AccessTokenPayload } from '@utils/token.util';

// aham is the issuer, so it verifies with its own public key — no HTTP call
// to itself. Strict verification also checks the blocklist (revoked refresh
// families and users), which only aham has.
const verifier = createAuth<AccessTokenPayload>({
	source: { key: config.jwt.key.public },
	issuer: config.url.auth,
	check: async ({ fid, sub }) =>
		(await service$blocklist.family.check(fid)) ||
		(await service$blocklist.user.check(sub)),
});

// soft: token optional, never throws. base: valid token required. strict:
// base + blocklist; mount after base to reuse its verified user.
export const guard = middleware.auth(verifier, {
	unauthorized: () => new AppError(enum$error.key.UNAUTHORIZED),
	invalid: () => new AppError(enum$error.key.INVALID_TOKEN),
});
