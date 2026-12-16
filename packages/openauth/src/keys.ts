import { exportPublicJwk, generateKeyPair, importPrivateKeyPemOrThrow, importSpkiPemOrThrow } from 'micro509/keys';
import { Storage, StorageAdapter } from './storage/storage.js';

const signingAlg = 'ES256';
const encryptionAlg = 'RSA-OAEP-512';
const keyAlgorithms = {
	ES256: { kind: 'ecdsa', curve: 'P-256' },
	RS512: { kind: 'rsa', hash: 'SHA-512' },
	'RSA-OAEP-512': { kind: 'rsa', scheme: 'oaep', hash: 'SHA-512' },
} as const;

interface SerializedKeyPair {
	id: string;
	publicKey: string;
	privateKey: string;
	created: number;
	alg: string;
	expired?: number;
}

export interface KeyPair {
	id: string;
	alg: string;
	public: CryptoKey;
	private: CryptoKey;
	created: Date;
	expired?: Date;
	jwk: Partial<JsonWebKey> & {
		kid?: string;
		x5c?: string[];
		x5t?: string;
		'x5t#S256'?: string;
		x5u?: string;
		pub?: string;
		priv?: string;
	};
}

async function loadKeyPair(value: SerializedKeyPair, alg: keyof typeof keyAlgorithms): Promise<KeyPair> {
	const algorithm = keyAlgorithms[alg];
	const publicKey = await importSpkiPemOrThrow(value.publicKey, algorithm);
	const privateKey = await importPrivateKeyPemOrThrow(value.privateKey, algorithm, { extractable: false });
	const { ext, key_ops, alg: webCryptoAlgorithm, ...jwk } = await exportPublicJwk(publicKey);
	return {
		id: value.id,
		alg,
		created: new Date(value.created),
		expired: value.expired ? new Date(value.expired) : undefined,
		public: publicKey,
		private: privateKey,
		jwk: { ...jwk, kid: value.id },
	};
}

/**
 * @deprecated use `signingKeys` instead
 */
export async function legacySigningKeys(
	storage: StorageAdapter,
): Promise<KeyPair[]> {
	const results = [] as KeyPair[];
	const scanner = Storage.scan<SerializedKeyPair>(storage, ['oauth:key']);
	for await (const [_key, value] of scanner) {
		const key = await loadKeyPair(value, 'RS512');
		key.expired = new Date(1735858114000);
		results.push(key);
	}
	return results;
}

export async function signingKeys(storage: StorageAdapter): Promise<KeyPair[]> {
	const results = [] as KeyPair[];
	const scanner = Storage.scan<SerializedKeyPair>(storage, ['signing:key']);
	for await (const [_key, value] of scanner) {
		const key = await loadKeyPair(value, signingAlg);
		key.jwk.use = 'sig';
		results.push(key);
	}
	results.sort((a, b) => b.created.getTime() - a.created.getTime());
	if (results.filter((item) => !item.expired).length) return results;

	const key = await generateKeyPair(keyAlgorithms[signingAlg]);
	const serialized: SerializedKeyPair = {
		id: crypto.randomUUID(),
		publicKey: await key.exportSpkiPem(),
		privateKey: await key.exportPkcs8Pem(),
		created: Date.now(),
		alg: signingAlg,
	};
	await Storage.set(storage, ['signing:key', serialized.id], serialized);
	return signingKeys(storage);
}

export async function encryptionKeys(
	storage: StorageAdapter,
): Promise<KeyPair[]> {
	const results = [] as KeyPair[];
	const scanner = Storage.scan<SerializedKeyPair>(storage, ['encryption:key']);
	for await (const [_key, value] of scanner) {
		results.push(await loadKeyPair(value, encryptionAlg));
	}
	results.sort((a, b) => b.created.getTime() - a.created.getTime());
	if (results.filter((item) => !item.expired).length) return results;

	const key = await generateKeyPair(keyAlgorithms[encryptionAlg]);
	const serialized: SerializedKeyPair = {
		id: crypto.randomUUID(),
		publicKey: await key.exportSpkiPem(),
		privateKey: await key.exportPkcs8Pem(),
		created: Date.now(),
		alg: encryptionAlg,
	};
	await Storage.set(storage, ['encryption:key', serialized.id], serialized);
	return encryptionKeys(storage);
}
