// Smoke-tests the OAuth flow against a running aham and real Google, acting as
// the client: makes a PKCE pair, calls /start, opens the browser, catches the
// redirect, exchanges the code, and checks the result.
//
//   bun run oauth:smoke                      # main flow + reuse check
//   bun run oauth:smoke -- --all             # + wrong-verifier and cancel rounds
//   bun run oauth:smoke -- --aham http://localhost:3000 --redirect http://localhost:5173
//
// Defaults: --aham = AUTH_SERVICE_URL, --redirect = CLIENT_URL. The redirect
// must be an http URL on a free local port (stop the client app first), with
// its origin in the running aham's OAUTH_REDIRECT_ORIGINS.

import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { parseArgs } from 'node:util';
import { config } from '@config';
import { utils$token } from '@utils/token.util';

const { values: args } = parseArgs({
	options: {
		aham: { type: 'string', default: config.url.auth },
		redirect: { type: 'string', default: config.url.client },
		provider: { type: 'string', default: 'google' },
		all: { type: 'boolean', default: false },
	},
});
const aham = args.aham.replace(/\/$/, '');
const redirectURL = args.redirect;
const startPath = `/api/oauth/${args.provider}/start`;
const WAIT_MS = 5 * 60 * 1000;
const REQUEST_MS = 15_000;

type ApiBody = {
	data?: {
		redirect?: string;
		accessToken?: string;
		refreshToken?: string;
		id?: string;
		email?: string;
		name?: string | null;
		email_verified_at?: string | null;
	};
};

let failures = 0;
function check(name: string, ok: boolean, detail = '') {
	if (!ok) failures++;
	const suffix = detail ? `  (${detail})` : '';
	console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${suffix}`);
}

const startQuery = (challenge: string, redirect = redirectURL) =>
	new URLSearchParams({
		redirect,
		code_challenge: challenge, // method omitted: aham defaults to S256
	}).toString();

async function api(path: string, init: RequestInit = {}) {
	const res = await fetch(`${aham}${path}`, {
		signal: AbortSignal.timeout(REQUEST_MS),
		...init,
		headers: { 'content-type': 'application/json', ...init.headers },
	});
	const body = (await res.json().catch(() => null)) as ApiBody | null;
	return { status: res.status, data: body?.data };
}

const exchange = (code: string, verifier: string) =>
	api('/api/oauth/exchange', {
		method: 'POST',
		body: JSON.stringify({ code, code_verifier: verifier }),
	});

// --- browser + redirect listener ----------------------------------------

// Platform-specific: macOS `open`, Windows `start`, else `xdg-open`.
// The URL is always printed too, in case this fails.
function openBrowser(url: string) {
	let command = 'xdg-open';
	let params = [url];
	if (process.platform === 'darwin') {
		command = 'open';
	} else if (process.platform === 'win32') {
		command = 'cmd';
		// cmd would split the URL at each unescaped &
		params = ['/c', 'start', '""', url.replaceAll('&', '^&')];
	}
	execFile(command, params, () => {});
}

/** Open `url` in the browser and resolve with the query aham redirects back with. */
function signIn(url: string, prompt: string): Promise<URLSearchParams> {
	const target = new URL(redirectURL);
	// node's listen() takes an IPv6 address without the URL's brackets
	const host = target.hostname.replace(/^\[|\]$/g, '');
	return new Promise((resolve, reject) => {
		const server = createServer((req, res) => {
			const query = new URL(req.url ?? '/', target).searchParams;
			if (!query.has('code') && !query.has('error')) {
				res.writeHead(404).end(); // favicon and the like
				return;
			}
			res
				.writeHead(200, { 'content-type': 'text/html', connection: 'close' })
				.end('<p>aham OAuth smoke test: done, you can close this tab.</p>');
			clearTimeout(timer);
			server.close();
			resolve(query);
		});
		const timer = setTimeout(() => {
			server.close();
			reject(new Error(`no redirect to ${redirectURL} within 5 minutes`));
		}, WAIT_MS);
		server.on('error', (err) => {
			clearTimeout(timer);
			reject(err);
		});
		server.listen(Number(target.port || 80), host, () => {
			console.log(`\n${prompt}\n  ${url}\n`);
			openBrowser(url);
		});
	});
}

async function signInRound(prompt: string) {
	const client = utils$token.pkce();
	const start = await api(`${startPath}?${startQuery(client.challenge)}`);
	const authorize = start.data?.redirect;
	if (!authorize) throw new Error(`start failed with ${start.status}`);
	const query = await signIn(authorize, prompt);
	return { ...client, code: query.get('code'), error: query.get('error') };
}

// --- checks -------------------------------------------------------------

async function checkStart() {
	const { challenge } = utils$token.pkce();
	const start = await api(`${startPath}?${startQuery(challenge)}`);
	const authorize = start.data?.redirect;
	check(
		'start returns the provider URL as JSON',
		start.status === 200 && !!authorize,
		`status ${start.status}`,
	);
	if (!authorize) {
		console.log(`      is ${redirectURL} in aham's OAUTH_REDIRECT_ORIGINS?`);
		return false;
	}
	const url = new URL(authorize);
	check(
		'provider URL carries state, nonce and an S256 challenge (not ours)',
		!!url.searchParams.get('state') &&
			!!url.searchParams.get('nonce') &&
			url.searchParams.get('code_challenge_method') === 'S256' &&
			url.searchParams.get('code_challenge') !== challenge,
	);

	const evil = await api(
		`${startPath}?${startQuery(challenge, 'https://evil.example/cb')}`,
	);
	check(
		'redirect off the allowlist → 400',
		evil.status === 400,
		`got ${evil.status}`,
	);
	const plain = await api(
		`${startPath}?code_challenge=${challenge}&code_challenge_method=plain`,
	);
	check(
		'code_challenge_method=plain → 422',
		plain.status === 422,
		`got ${plain.status}`,
	);
	return true;
}

async function checkMainRound() {
	const round = await signInRound(
		'Round 1: sign in and click ALLOW / Continue at the provider',
	);
	check('the redirect carries a code', !!round.code, round.error ?? '');
	if (!round.code) return;

	const ex = await exchange(round.code, round.verifier);
	const accessToken = ex.data?.accessToken;
	check(
		'exchange with the right verifier → tokens',
		ex.status === 200 && !!accessToken,
		`status ${ex.status}`,
	);
	if (!accessToken) return;

	const me = await api('/api/user/me', {
		headers: { authorization: `Bearer ${accessToken}` },
	});
	check(
		'access token works on /user/me',
		me.status === 200,
		`status ${me.status}`,
	);
	if (me.data) {
		const { email, name, id } = me.data;
		console.log(`      signed in as ${email} (${name ?? 'no name'}), id ${id}`);
		check('email is marked verified', !!me.data.email_verified_at);
	}

	const reuse = await exchange(round.code, round.verifier);
	check(
		'same code a second time → 401',
		reuse.status === 401,
		`got ${reuse.status}`,
	);
	const refresh = await api('/api/session/refresh', {
		method: 'POST',
		body: JSON.stringify({ refreshToken: ex.data?.refreshToken }),
	});
	check(
		'code reuse revoked that session (refresh → 401)',
		refresh.status === 401,
		`got ${refresh.status}`,
	);
}

async function checkWrongVerifier() {
	const round = await signInRound(
		'Round 2: sign in again (tests a wrong verifier)',
	);
	check('the redirect carries a code', !!round.code, round.error ?? '');
	if (!round.code) return;

	const wrong = await exchange(round.code, utils$token.pkce().verifier);
	check(
		'exchange with another verifier → 401',
		wrong.status === 401,
		`got ${wrong.status}`,
	);
	const own = await exchange(round.code, round.verifier);
	check(
		'the code still works for its own verifier',
		own.status === 200,
		`got ${own.status}`,
	);
}

async function checkCancel() {
	// failures land on CLIENT_URL, whatever `redirect` asked for
	if (new URL(redirectURL).origin !== new URL(config.url.client).origin) {
		console.log('SKIP  cancel round (--redirect is not on CLIENT_URL)');
		return;
	}
	const round = await signInRound('Round 3: click CANCEL / deny at the provider');
	check(
		'cancelling → ?error=OAUTH_CANCELLED',
		round.error === 'OAUTH_CANCELLED',
		round.error ?? 'got a code',
	);
}

async function main() {
	if (new URL(redirectURL).protocol !== 'http:') {
		throw new Error(`--redirect must be a local http URL, got ${redirectURL}`);
	}
	console.log(`aham: ${aham}\nredirect: ${redirectURL}\n`);

	const live = await api('/api/health/live').catch(() => null);
	check('aham is reachable', live?.status === 200);
	if (live?.status !== 200) return;
	if (!(await checkStart())) return;

	await checkMainRound();
	if (!args.all) return;
	await checkWrongVerifier();
	await checkCancel();
}

await main().catch((err) => {
	failures++;
	console.error(`FAIL  ${err instanceof Error ? err.message : err}`);
});
console.log(failures ? `\n${failures} check(s) failed` : '\nall checks passed');
process.exitCode = failures ? 1 : 0;
