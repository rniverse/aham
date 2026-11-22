import { Elysia } from '@rniverse/shared/elysia';
import { utils$token } from '@utils/token.util';

export const wellknownAPI = new Elysia().get('/.well-known/jwks.json', () =>
	utils$token.jwks(),
);
