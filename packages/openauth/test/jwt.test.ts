import { expect, mock, spyOn, test } from 'bun:test';
import { Hono } from 'hono';
import { generateKeyPairSync, pbkdf2Sync } from 'node:crypto';
import { object, string } from 'valibot';
import { createClient } from '../src/client.js';
import { InvalidAccessTokenError } from '../src/error.js';
import { jwt } from '../src/jwt.js';
import { legacySigningKeys } from '../src/keys.js';
import { validatePKCE } from '../src/pkce.js';
import { Oauth2Provider } from '../src/provider/oauth2.js';
import { OidcProvider } from '../src/provider/oidc.js';
import { PBKDF2Hasher } from '../src/provider/password.js';
import { MemoryStorage } from '../src/storage/memory.js';
import { Storage } from '../src/storage/storage.js';

const issuer = 'https://issuer.example';
const subjects = { user: object({ id: string() }) };
const access = { iss: issuer, aud: 'client', mode: 'access', type: 'user', properties: { id: 'alice' } };

function clientWithKeys(keys: object[]) {
	const fetch = mock(async (url: string) => {
		const data = url === issuer + '/jwks' ? { keys } : { jwks_uri: issuer + '/jwks' };
		return { ok: true, json: async () => data };
	});
	return { client: createClient({ issuer, clientID: 'client', fetch }), fetch };
}

const signingKeys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const publicJwk = { ...await crypto.subtle.exportKey('jwk', signingKeys.publicKey), kid: 'sst' };

test('the public helper preserves the JWT header, optional expiry and future iat', async () => {
	const payload = { iss: '', aud: '', iat: Math.floor(Date.now() / 1000) + 60 };
	const token = await jwt.create(payload, 'ES256', signingKeys.privateKey);
	expect(await jwt.verify(token, signingKeys.publicKey)).toEqual({
		protectedHeader: { alg: 'ES256', kid: 'sst', typ: 'JWT' },
		payload,
	});
	const [header, claims, signature] = token.split('.');
	expect(
		await crypto.subtle.verify(
			{ name: 'ECDSA', hash: 'SHA-256' },
			signingKeys.publicKey,
			Buffer.from(signature, 'base64url'),
			Buffer.from(header + '.' + claims),
		),
	).toBe(true);
	for (const claim of ['iat', 'exp', 'nbf']) {
		await expect(jwt.create({ [claim]: Infinity }, 'ES256', signingKeys.privateKey)).rejects.toThrow();
	}
});

test('the client caches a rotated JWKS and verifies large access tokens using a JSON-only fetch adapter', async () => {
	const previous = Array.from({ length: 32 }, (_, id) => ({ ...publicJwk, kid: String(id) }));
	const { client, fetch } = clientWithKeys([...previous, publicJwk]);
	const properties = { id: 'a'.repeat(16500) };
	const token = await jwt.create({ ...access, properties }, 'ES256', signingKeys.privateKey);
	for (let i = 0; i < 2; i++) {
		expect(await client.verify(subjects, token)).toEqual({ aud: 'client', subject: { type: 'user', properties } });
	}
	expect(fetch).toHaveBeenCalledTimes(2);
});

test('an expired token with a wrong issuer, invalid signature or future nbf cannot trigger refresh', async () => {
	const { client, fetch } = clientWithKeys([publicJwk]);
	const other = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
	const expired = { ...access, exp: 1 };
	for (const token of [
		await jwt.create({ ...expired, iss: '' }, 'ES256', signingKeys.privateKey),
		await jwt.create({ ...expired, nbf: Math.floor(Date.now() / 1000) + 60 }, 'ES256', signingKeys.privateKey),
		await jwt.create(expired, 'ES256', other.privateKey),
	]) {
		expect((await client.verify(subjects, token, { refresh: 'refresh' })).err).toBeInstanceOf(InvalidAccessTokenError);
	}
	expect(fetch).toHaveBeenCalledTimes(2);
});

test('legacy PKCS#8 and SPKI records retain their RS512 key ID and expiration', async () => {
	const storage = MemoryStorage();
	const keys = generateKeyPairSync('rsa', {
		modulusLength: 2048,
		publicKeyEncoding: { type: 'spki', format: 'pem' },
		privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
	});
	await Storage.set(storage, ['oauth:key', 'legacy'], { ...keys, id: 'legacy', created: 1 });
	const [legacy] = await legacySigningKeys(storage);
	expect(legacy.private.extractable).toBe(false);
	expect(legacy.expired?.getTime()).toBe(1735858114000);
	expect(legacy.jwk.kid).toBe('legacy');
	expect(legacy.jwk.d).toBeUndefined();
	const token = await jwt.create(access, legacy.alg, legacy.private);
	expect((await jwt.verify(token, legacy.public)).payload).toEqual(access);
});

test('HS256 accepts only a matching secret key and rejects tampered claims', async () => {
	const secret = await crypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
	const token = await jwt.create(access, 'HS256', secret);
	expect((await jwt.verify(token, secret)).payload).toEqual(access);
	await expect(jwt.verify(token, signingKeys.publicKey)).rejects.toThrow();
	await expect(jwt.create(access, 'HS384', secret)).rejects.toThrow();
	await expect(jwt.create(access, 'none', secret)).rejects.toThrow();
	const [header, , signature] = token.split('.');
	await expect(jwt.verify(header + '.e30.' + signature, secret)).rejects.toThrow();
	expect((await clientWithKeys([publicJwk]).client.verify(subjects, token)).err).toBeInstanceOf(
		InvalidAccessTokenError,
	);
});

test.each(
	[
		['EdDSA', { name: 'Ed25519' }],
		['Ed25519', { name: 'Ed25519' }],
		['ES512', { name: 'ECDSA', namedCurve: 'P-521' }],
		['PS256', { name: 'RSA-PSS', hash: 'SHA-256', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }],
	] as const,
)('%s verifies with a non-extractable public JWK and rejects ambiguous or mismatched keys', async (alg, params) => {
	const pair = await crypto.subtle.generateKey(params, true, ['sign', 'verify']);
	const key = { ...await crypto.subtle.exportKey('jwk', pair.publicKey), kid: 'sst', alg, ext: false };
	const token = await jwt.create(access, alg, pair.privateKey);
	const { client } = clientWithKeys([key, { ...key, key_ops: ['verify', 'verify'] }]);
	expect((await client.verify(subjects, token)).subject).toEqual({ type: 'user', properties: access.properties });
	for (const keys of [
		[key, key],
		[{ ...key, kid: 'other' }],
		[{ ...key, alg: 'ES256' }],
		[{ ...key, use: 'enc' }],
		[{ ...key, key_ops: ['verify', 'verify'] }],
	]) {
		const result = await clientWithKeys(keys).client.verify(subjects, token);
		expect(result.err).toBeInstanceOf(InvalidAccessTokenError);
	}
	for (const claims of [{ exp: 1 }, { iss: 'other' }, { nbf: Math.floor(Date.now() / 1000) + 60 }]) {
		const invalid = await jwt.create({ ...access, ...claims }, alg, pair.privateKey);
		expect((await client.verify(subjects, invalid)).err).toBeInstanceOf(InvalidAccessTokenError);
	}
});

test.each(['oauth2', 'oidc'])('%s callbacks verify the audience and enforce provider constraints', async (type) => {
	const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
	const key = { ...await crypto.subtle.exportKey('jwk', pair.publicKey), kid: 'sst', alg: 'EdDSA' };
	const jwks = issuer + '/jwks';
	const token = issuer + '/token';
	let status = 200;
	let idToken = '';
	const requests = spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
		if (String(url) === token) return Response.json({ id_token: idToken });
		if (String(url) === jwks) {
			if (type === 'oauth2') {
				expect(init?.redirect).toBe('manual');
				expect(new Headers(init?.headers).get('accept')).toBe('application/json, application/jwk-set+json');
			}
			return Response.json({ keys: [key] }, { status });
		}
		return Response.json({ jwks_uri: jwks });
	});
	try {
		const app = new Hono();
		app.onError((_error, c) => c.text('rejected', 400));
		const common = { clientID: 'client', scopes: [] };
		const provider = type === 'oidc'
			? OidcProvider({ ...common, issuer })
			: Oauth2Provider({ ...common, clientSecret: 'example', endpoint: { authorization: issuer, jwks, token } });
		provider.init(app, {
			name: type,
			storage: MemoryStorage(),
			get: async <T>() => ({ state: 'state', nonce: 'nonce', redirect: issuer } as T),
			set: async () => {},
			unset: () => {},
			forward: (_, response) => response,
			invalidate: async () => {},
			success: async (c) => c.text('verified'),
		});
		async function callback(aud: string | string[], nonce = 'nonce') {
			idToken = await jwt.create({ aud, nonce }, 'EdDSA', pair.privateKey);
			const body = new URLSearchParams({ state: 'state', id_token: idToken, code: 'code' });
			return (await app.request('/callback', { method: 'POST', body })).status;
		}
		expect(await callback(['other', 'client'])).toBe(200);
		expect(await callback('other')).toBe(400);
		expect(await callback('')).toBe(400);
		if (type === 'oidc') {
			expect(await callback('client', 'wrong')).toBe(400);
			expect(requests).toHaveBeenCalledTimes(2);
		} else {
			status = 202;
			expect(await callback('client')).toBe(400);
		}
	} finally {
		requests.mockRestore();
	}
});

test('PKCE and PBKDF2 use unpadded base64url compatible with earlier records', async () => {
	expect(
		await validatePKCE(
			'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
			'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
		),
	).toBe(true);
	const hasher = PBKDF2Hasher({ iterations: 2 });
	const record = await hasher.hash('example');
	const bytes = Buffer.from(record.salt, 'base64url');
	expect(record.hash).toEqual(pbkdf2Sync('example', bytes, 2, 32, 'sha256').toString('base64url'));
	expect(await hasher.verify('example', record)).toBe(true);
	expect(await hasher.verify('example', { ...record, salt: '%' })).toBe(false);
});
