/**
 * How the key that signed a token was made, as declared by the signer. Format
 * 2 tokens carry this as a signed byte, so a server can record which scheme
 * each account reports using.
 *
 * It is informational, not proof: whoever holds a key can sign any value. Do
 * not use it alone to grant or deny access (for example, to enforce a v1
 * cutover); enforce that through the account's stored address.
 */
export const AuthTokenKdf = {
	/** keccak over (username, password): `deriveKeyFromCredentials` */
	PASSWORD_V1: "password-v1",
	/** scrypt over (username, password): `deriveKeyFromCredentialsV2` */
	PASSWORD_V2: "password-v2",
	/** a key the user generated and holds; no password behind it */
	PRIVATE_KEY: "privateKey",
} as const;

export type AuthTokenKdf = (typeof AuthTokenKdf)[keyof typeof AuthTokenKdf];

/** The byte each `AuthTokenKdf` is encoded as in a format 2 token. */
export const AUTH_TOKEN_KDF_CODES: Readonly<Record<AuthTokenKdf, number>> =
	Object.freeze({
		[AuthTokenKdf.PASSWORD_V1]: 1,
		[AuthTokenKdf.PASSWORD_V2]: 2,
		[AuthTokenKdf.PRIVATE_KEY]: 3,
	});

const AUTH_TOKEN_V1_FIELD_SIZES = {
	description: 32,
	version: 1,
	validFrom: 4,
	validTo: 4,
	signer: 20,
	nonce: 3,
} as const;

/** Length of the 65-byte signature that leads every token, in hex characters. */
export const AUTH_TOKEN_SIGNATURE_HEX_LENGTH = 130;

export const AUTH_TOKEN_VERSIONS = Object.freeze({
	1: {
		description: "Chronicle API token",
		maxAge: 30 * 60, // 30 minutes
		// sizes of each data field in bytes
		fieldSizes: AUTH_TOKEN_V1_FIELD_SIZES,
		// signature + message, in hex characters, without 0x
		tokenLength: 258,
	},
	2: {
		description: "Chronicle API token",
		maxAge: 30 * 60, // 30 minutes
		// format 1 plus a trailing `kdf` byte (see AUTH_TOKEN_KDF_CODES)
		fieldSizes: { ...AUTH_TOKEN_V1_FIELD_SIZES, kdf: 1 },
		tokenLength: 260,
	},
} as const);

export type AuthTokenVersion = keyof typeof AUTH_TOKEN_VERSIONS;

/** The format `signAuthToken` writes. `verifyAuthToken` accepts every format in AUTH_TOKEN_VERSIONS. */
export const AUTH_TOKEN_VERSION = 2;
export const AUTH_TOKEN_SPEC = AUTH_TOKEN_VERSIONS[AUTH_TOKEN_VERSION];

export enum AuthTokenCode {
	VALID = "VALID",
	EXPIRED = "EXPIRED",
	NOT_YET_VALID = "NOT_YET_VALID",
	DURATION_EXCEEDS_MAX = "DURATION_EXCEEDS_MAX",
	INVALID_SIGNATURE = "INVALID_SIGNATURE",
	INVALID_VERSION = "INVALID_VERSION",
	MALFORMED_TOKEN = "MALFORMED_TOKEN",
	SIGNER_NOT_AUTHORIZED = "SIGNER_NOT_AUTHORIZED",
	MISSING_TOKEN = "MISSING_TOKEN",
}

let baseUrl: string | null = null;

try {
	// browser-side override for development
	baseUrl = localStorage.getItem("CHRONICLE_BASE_URL");
} catch {
	// ignore
}

// server-side override for development
baseUrl =
	baseUrl || process?.env?.CHRONICLE_BASE_URL || "https://chroniclelabs.org";

export const CHRONICLE_BASE_URL = baseUrl;
