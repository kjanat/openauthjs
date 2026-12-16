import { JWS_ALGORITHMS, type JsonObject, signJwt } from 'micro509/jose';
import { type JWTPayload, verifyToken } from './internal/jwt.js';
import { signAdditionalJwt } from './internal/jwt-compatibility.js';

export namespace jwt {
	export async function create(
		payload: JWTPayload,
		algorithm: string,
		privateKey: CryptoKey,
	) {
		for (const value of [payload.iat, payload.nbf, payload.exp]) {
			if (value !== undefined && !Number.isFinite(value)) throw new TypeError('Invalid JWT timestamp');
		}
		const supported = JWS_ALGORITHMS.find((name) => name === algorithm);
		if (!supported) return signAdditionalJwt(payload, algorithm, privateKey);
		return signJwt({
			claims: payload as JsonObject,
			algorithm: supported,
			privateKey,
			header: { kid: 'sst' },
		});
	}

	export function verify<T>(token: string, publicKey: CryptoKey) {
		return verifyToken<T>(token, publicKey);
	}
}
