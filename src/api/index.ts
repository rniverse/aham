import { config } from '@config';
import { cors, Elysia } from '@rniverse/shared/elysia';
import { protectedAPI } from './protected';
import { publicAPI } from './public';

export const createAPI = async () => {
	const allowAll = config.cors.origins.includes('*');

	const api = new Elysia({ prefix: '/api' })
		.use(
			cors({
				origin: allowAll ? true : config.cors.origins,
				// Reflecting every origin *with* credentials lets any site make
				// credentialed calls; only send credentials to a named list.
				credentials: !allowAll,
				allowedHeaders: ['content-type', 'authorization'],
			}),
		)
		.use(publicAPI)
		.use(protectedAPI);

	return api;
};
