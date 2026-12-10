import { scryptAsync } from "@noble/hashes/scrypt.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { bytesToHex, concatHex, keccak256, toHex, type Hex } from "viem";

/**
 * Canonical form of a username before it is hashed or compared. Lowercases
 * and applies Unicode NFC normalisation so that NFC/NFD-equivalent inputs
 * (e.g. "café" as U+00E9 vs "café" as e + U+0301) map to the same derived
 * signer. Whitespace is intentionally NOT trimmed here: silently dropping
 * surrounding whitespace would let two different inputs map to the same
 * signer without the user knowing.
 */
export function normalizeUsername(username: string): string {
	return username.toLowerCase().normalize("NFC");
}

/**
 * Derive the deterministic private key the auth flow uses for a given
 * (username, password) pair. Username and password are hashed independently
 * so a collision between e.g. (`alice`, `bobpass`) and (`alicebob`, `pass`)
 * is impossible.
 *
 * This is the v1 scheme: three keccak hashes with no work factor, so anyone
 * who sees the signer address can test password guesses at GPU speed. New
 * accounts and password changes use `deriveKeyFromCredentialsV2`.
 *
 * Any change here changes the deterministic mapping from (username, password)
 * to a signer address. Two callers using different versions of this code will
 * disagree about which account a credential pair refers to.
 */
export function deriveKeyFromCredentials(
	username: string,
	password: string,
): Hex {
	const usernameHash = keccak256(
		toHex(`Chronicle API Auth username: ${normalizeUsername(username)}`),
	);
	const passwordHash = keccak256(
		toHex(`Chronicle API Auth password: ${password}`),
	);
	return keccak256(concatHex([usernameHash, passwordHash]));
}

/**
 * Parameters of the v2 credential derivation. They fix the signer address of
 * every v2 account: changing any of them moves every account to a new address,
 * which needs a new version and a re-key of every account.
 *
 * N=2^17, r=8 uses 128 MiB and takes about 0.3 s in V8 on a recent laptop.
 */
export const CREDENTIALS_V2_SCRYPT_PARAMS = Object.freeze({
	N: 2 ** 17,
	r: 8,
	p: 1,
	dkLen: 32,
});

/** The scrypt salt for a username: domain-separated, normalised username. */
export function credentialsV2Salt(username: string): string {
	return `Chronicle API Auth v2 salt: ${normalizeUsername(username)}`;
}

/**
 * Derive the private key for a (username, password) pair with the v2 scheme:
 * scrypt (CREDENTIALS_V2_SCRYPT_PARAMS) over the password, salted with the
 * normalised username. Unlike v1, each guess costs memory and time, so a
 * published signer address no longer allows fast offline guessing.
 *
 * The password is used as given (UTF-8, not trimmed, not normalised), the same
 * as in v1.
 *
 * Each call holds 128 MiB until it finishes. A server that derives from
 * untrusted requests must rate-limit before deriving and cap how many
 * derivations run at once (a semaphore or queue), or concurrent requests can
 * exhaust its memory.
 *
 * Any change here changes the signer address of every v2 account.
 */
export async function deriveKeyFromCredentialsV2(
	username: string,
	password: string,
): Promise<Hex> {
	const { N, r, p, dkLen } = CREDENTIALS_V2_SCRYPT_PARAMS;
	// noble-hashes 2.x takes bytes only; the password and salt are UTF-8.
	const key = await scryptAsync(
		utf8ToBytes(password),
		utf8ToBytes(credentialsV2Salt(username)),
		{
			N,
			r,
			p,
			dkLen,
		},
	);

	return bytesToHex(key);
}

/** Which credential derivation `signAuthTokenFromCredentials` uses. */
export const CredentialsVersion = {
	V1: "v1",
	V2: "v2",
} as const;

export type CredentialsVersion =
	(typeof CredentialsVersion)[keyof typeof CredentialsVersion];

export const AuthTokenErrorCode = {
	MISSING_FIELDS: "MISSING_FIELDS",
	INVALID_CREDENTIALS_VERSION: "INVALID_CREDENTIALS_VERSION",
	INVALID_DURATION: "INVALID_DURATION",
	DURATION_EXCEEDS_MAX: "DURATION_EXCEEDS_MAX",
	TOKEN_FAILED: "TOKEN_FAILED",
} as const;

export type AuthTokenErrorCode =
	(typeof AuthTokenErrorCode)[keyof typeof AuthTokenErrorCode];

export class AuthTokenError extends Error {
	readonly error = true as const;
	readonly code: AuthTokenErrorCode;

	constructor(code: AuthTokenErrorCode, message: string) {
		super(message);
		this.name = "AuthTokenError";
		this.code = code;
	}

	toJSON() {
		return { error: this.error, code: this.code, message: this.message };
	}
}
