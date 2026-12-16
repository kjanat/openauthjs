import {
	createJwksKeyResolver,
	type Jwks,
	type JwsKeyResolver,
	decodeJwtUnverified,
	parseJwks,
	type RegisteredClaims,
	validateJwks,
	verifyJwt,
} from 'micro509/jose';
import { unwrap } from 'micro509/result';
import type { KeyPair } from '../keys.js';
import { ExpiredTokenError, tokenLimits, verifyAdditionalJwt } from './jwt-compatibility.js';

export type JWTPayload =
	& {
		-readonly [K in keyof Omit<RegisteredClaims, 'aud'>]: RegisteredClaims[K];
	}
	& { aud?: string | string[]; [name: string]: unknown };

export interface JWTHeader {
	alg: string;
	typ?: string;
	kid?: string;
	cty?: string;
	b64?: boolean;
	crit?: string[];
	jku?: string;
	jwk?: Omit<KeyPair['jwk'], 'd' | 'dp' | 'dq' | 'k' | 'p' | 'q' | 'qi' | 'priv' | 'oth'>;
	x5t?: string;
	'x5t#S256'?: string;
	x5c?: string[];
	x5u?: string;
	[name: string]: unknown;
}

// Issuers retain expired public keys for tokens issued before a rotation.
const jwksLimits = { maxKeys: 1024, maxBytes: 2 * 1024 * 1024 };

export interface VerificationKeys {
	jwks: Jwks;
	resolve: JwsKeyResolver;
}

export async function readVerificationKeys(response: {
	ok: boolean;
	json(): Promise<unknown>;
	arrayBuffer?(): Promise<ArrayBuffer>;
}): Promise<VerificationKeys> {
	if (!response.ok) throw new Error('JWKS request failed');
	const jwks = response.arrayBuffer
		? unwrap(parseJwks(new Uint8Array(await response.arrayBuffer()), jwksLimits))
		: unwrap(validateJwks(await response.json(), jwksLimits));
	return { jwks, resolve: createJwksKeyResolver(jwks) };
}

export async function verifyToken<T>(
	token: string,
	key: CryptoKey | VerificationKeys,
	options: { issuer?: string; audience?: string } = {},
) {
	const now = Math.floor(Date.now() / 1000);
	const result = await verifyJwt(token, {
		key: 'resolve' in key ? key.resolve : key,
		algorithms: ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'],
		tokenType: { unchecked: true },
		limits: tokenLimits,
		claims: {
			issuer: options.issuer ?? { unchecked: true },
			audience: options.audience ?? { unchecked: true },
			requiredClaims: [],
			futureIssuedAt: 'allow',
			now: () => new Date(now * 1000),
		},
	});
	// micro509 checks expiration before nbf. Refresh only a token that was valid.
	if (!result.ok && result.code === 'expired') {
		const { claims } = unwrap(decodeJwtUnverified(token, tokenLimits));
		if (typeof claims.nbf === 'number' && claims.nbf > now) throw new Error('JWT is not yet valid');
		throw new ExpiredTokenError();
	}
	const verified = !result.ok && result.code === 'algorithm_not_allowed'
		? await verifyAdditionalJwt(token, 'jwks' in key ? key.jwks : key, options)
		: unwrap(result);
	return {
		payload: verified.claims as T & JWTPayload,
		protectedHeader: verified.header.members as JWTHeader,
	};
}
