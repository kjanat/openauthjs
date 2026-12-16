import { base64UrlEncode, decodeJwtUnverified, type Jwks, type JwsHeader, parseCompactJws } from 'micro509/jose';
import { importPublicJwkOrThrow } from 'micro509/keys';
import { unwrap } from 'micro509/result';

export class ExpiredTokenError extends Error {}

// Account for existing access tokens carrying a complete serialized subject.
export const tokenLimits = {
	maxTokenLength: 2 * 1024 * 1024,
	maxPayloadBytes: 1024 * 1024,
	maxJsonDepth: 64,
	maxJsonNodes: 65536,
};

// These algorithms are part of the OpenAuth JWT and provider APIs but are outside
// micro509 0.21's JWS profile. Web Crypto performs only the additional operations.
const additionalAlgorithms = {
	HS256: { name: 'HMAC', hash: 'SHA-256' },
	HS384: { name: 'HMAC', hash: 'SHA-384' },
	HS512: { name: 'HMAC', hash: 'SHA-512' },
	PS256: { name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 },
	PS384: { name: 'RSA-PSS', hash: 'SHA-384', saltLength: 48 },
	PS512: { name: 'RSA-PSS', hash: 'SHA-512', saltLength: 64 },
	ES512: { name: 'ECDSA', namedCurve: 'P-521', hash: 'SHA-512' },
	EdDSA: { name: 'Ed25519' },
	Ed25519: { name: 'Ed25519' },
} as const;

function additionalAlgorithm(alg: string) {
	if (!Object.hasOwn(additionalAlgorithms, alg)) throw new Error('Unsupported JWT algorithm');
	return additionalAlgorithms[alg as keyof typeof additionalAlgorithms];
}

type Algorithm = ReturnType<typeof additionalAlgorithm>;

function checkKey(key: CryptoKey, algorithm: Algorithm) {
	const actual = key.algorithm;
	if (actual.name !== algorithm.name) throw new Error('Incompatible JWT key');
	if (algorithm.name === 'ECDSA') {
		if (!('namedCurve' in actual) || actual.namedCurve !== algorithm.namedCurve) {
			throw new Error('Expected a P-521 key');
		}
	}
	if (algorithm.name === 'RSA-PSS' || algorithm.name === 'HMAC') {
		if (!('hash' in actual) || (actual.hash as { name: string }).name !== algorithm.hash) {
			throw new Error('Incompatible JWT key hash');
		}
	}
	if (
		algorithm.name === 'RSA-PSS' && (!('modulusLength' in actual)
			|| typeof actual.modulusLength !== 'number' || actual.modulusLength < 2048)
	) {
		throw new Error('Expected an RSA key of at least 2048 bits');
	}
}

async function publicVerificationKey(jwks: Jwks, header: JwsHeader, algorithm: Algorithm) {
	if (algorithm.name === 'HMAC') throw new Error('A public JWKS cannot provide an HMAC secret');
	const matches = jwks.keys.filter(({ members }) => {
		if (header.kid !== undefined && members.kid !== header.kid) return false;
		if (members.alg !== undefined && members.alg !== header.alg) return false;
		if (members.use !== undefined && members.use !== 'sig') return false;
		if (members.ext !== undefined && typeof members.ext !== 'boolean') return false;
		const operations = members.key_ops;
		if (operations !== undefined) {
			if (!Array.isArray(operations) || !operations.includes('verify')) return false;
			if (!operations.every((op) => typeof op === 'string') || new Set(operations).size !== operations.length) {
				return false;
			}
		}
		if (algorithm.name === 'RSA-PSS') return members.kty === 'RSA';
		if (algorithm.name === 'ECDSA') return members.kty === 'EC' && members.crv === 'P-521';
		return members.kty === 'OKP' && members.crv === 'Ed25519';
	});
	if (matches.length !== 1) throw new Error('Expected one matching JWT verification key');
	// The resolver imports public material independently of the producer's export policy.
	const { alg, ext, ...members } = matches[0].members;
	if (typeof members.kty !== 'string') throw new Error('Invalid JWK key type');
	const jwk = { ...members, kty: members.kty };
	if (algorithm.name === 'RSA-PSS') {
		return importPublicJwkOrThrow(jwk, { kind: 'rsa', scheme: 'pss', hash: algorithm.hash });
	}
	return importPublicJwkOrThrow(jwk);
}

function encodePart(value: object) {
	return base64UrlEncode(new TextEncoder().encode(JSON.stringify(value)));
}

export async function signAdditionalJwt(payload: object, alg: string, key: CryptoKey) {
	const algorithm = additionalAlgorithm(alg);
	checkKey(key, algorithm);
	const header = encodePart({ alg, typ: 'JWT', kid: 'sst' });
	const input = `${header}.${encodePart(payload)}`;
	const signature = await crypto.subtle.sign(algorithm, key, new TextEncoder().encode(input));
	return `${input}.${base64UrlEncode(new Uint8Array(signature))}`;
}

export async function verifyAdditionalJwt(
	token: string,
	keys: CryptoKey | Jwks,
	options: { issuer?: string; audience?: string },
) {
	const { header, signature, signingInput } = unwrap(parseCompactJws(token, tokenLimits));
	const algorithm = additionalAlgorithm(header.alg);
	const key = 'keys' in keys ? await publicVerificationKey(keys, header, algorithm) : keys;
	checkKey(key, algorithm);
	if (!await crypto.subtle.verify(algorithm, key, signature, signingInput)) {
		throw new Error('Invalid JWT signature');
	}
	const { claims } = unwrap(decodeJwtUnverified(token, tokenLimits));
	const { iss, aud, nbf, iat, exp } = claims;
	if (options.issuer !== undefined && iss !== options.issuer) throw new Error('Invalid JWT issuer');
	if (
		options.audience !== undefined && aud !== options.audience
		&& !(Array.isArray(aud) && aud.includes(options.audience))
	) {
		throw new Error('Invalid JWT audience');
	}
	const now = Math.floor(Date.now() / 1000);
	if (iat !== undefined && typeof iat !== 'number') throw new Error('Invalid JWT issued-at time');
	if (nbf !== undefined && (typeof nbf !== 'number' || nbf > now)) throw new Error('JWT is not yet valid');
	if (exp !== undefined) {
		if (typeof exp !== 'number') throw new Error('Invalid JWT expiration time');
		if (exp <= now) throw new ExpiredTokenError();
	}
	return { claims, header };
}
