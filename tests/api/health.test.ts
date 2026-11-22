import { afterEach, describe, expect, it, type Mock, spyOn } from 'bun:test';
import { http } from '@connections';
import { call, getApp } from '../utils';

// The routes come from `@rniverse/shared/elysia` (`plugin.health`), which has
// its own tests. These only check aham's wiring.
const notify = () => {
	const client = http().get('notify');
	if (!client) throw new Error('notify client not configured');
	return client;
};

describe('GET /api/health/*', () => {
	let spy: Mock<ReturnType<typeof notify>['health']> | undefined;
	afterEach(() => spy?.mockRestore());

	it('live is 200', async () => {
		const app = await getApp();
		const { status, body } = await call(app, 'GET', '/api/health/live');
		expect(status).toBe(200);
		expect(body).toEqual({ status: 'pass' });
	});

	it('ready checks Postgres only — notify down never fails it', async () => {
		spy = spyOn(notify(), 'health').mockResolvedValue({
			ok: false,
			error: new Error('down'),
		});
		const app = await getApp();
		const { status, body } = await call(app, 'GET', '/api/health/ready');
		expect(status).toBe(200);
		expect(body).toEqual({ status: 'pass' });
		expect(spy).not.toHaveBeenCalled();
	});

	it('details lists Postgres (required) and notify (a service, never required)', async () => {
		const app = await getApp();
		const { status, body } = await call(app, 'GET', '/api/health/details');
		expect(status).toBe(200);
		expect(body.checks.postgres).toMatchObject({
			kind: 'connection',
			required: true,
			status: 'pass',
		});
		expect(body.checks.notify).toMatchObject({
			kind: 'service',
			required: false,
		});
	});
});
