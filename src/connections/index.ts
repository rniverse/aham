import { config } from '@config';
import { createRegistry } from '@rniverse/shared/registry';
import { postgres } from './postgres.connection';

const registry = createRegistry({
	name: config.appName,
	connections: [{ name: 'postgres', connector: postgres, required: true }],
	// Services are never required: notify being down shows in
	// `/api/health/details` only and never fails aham's readiness.
	http: [
		{
			name: 'notify',
			...config.services.notify,
			baseURL: config.services.notify.url,
		},
	],
});

export const connections = registry.connections;
export const http = registry.http;
export const health = registry.health;

export const pg = () => postgres.getInstance();
