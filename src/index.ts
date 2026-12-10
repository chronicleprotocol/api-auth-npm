import { bytesToHex, getAddress, Hex, hexToBytes } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
	AUTH_TOKEN_KDF_CODES,
	AUTH_TOKEN_SIGNATURE_HEX_LENGTH,
	AUTH_TOKEN_SPEC,
	AUTH_TOKEN_VERSION,
	AUTH_TOKEN_VERSIONS,
	AuthTokenCode,
	AuthTokenKdf,
} from "./constants.js";
import {
	AuthTokenError,
	AuthTokenErrorCode,
	CredentialsVersion,
	deriveKeyFromCredentials,
	deriveKeyFromCredentialsV2,
} from "./credentials.js";
import verifyMessage from "./verifyMessage.js";

import type { AuthTokenMessage } from "./types.js";
import {
	authTokenBytesToMessage,
	authTokenFormatForLength,
	authTokenMessageToBytes,
} from "./utils.js";

export {
	AUTH_TOKEN_VERSION,
	AuthTokenCode,
	AuthTokenKdf,
	type AuthTokenVersion,
} from "./constants.js";
export {
	AuthTokenError,
	AuthTokenErrorCode,
	CREDENTIALS_V2_SCRYPT_PARAMS,
	credentialsV2Salt,
	CredentialsVersion,
	deriveKeyFromCredentials,
	deriveKeyFromCredentialsV2,
	normalizeUsername,
} from "./credentials.js";
export type { AuthTokenMessage } from "./types.js";

/**
 * Sign a format 2 auth token with `privateKey`.
 *
 * `kdf` declares how the key was made, and is signed into the token. It
 * defaults to `privateKey`. A caller that signs with a key derived from a
 * username and password must pass `password-v1` or `password-v2`, or use
 * `signAuthTokenFromCredentials`, which sets it.
 */
export async function signAuthToken({
	privateKey,
	duration = AUTH_TOKEN_SPEC.maxAge,
	kdf = AuthTokenKdf.PRIVATE_KEY,
}: {
	privateKey: Hex;
	duration?: number;
	kdf?: AuthTokenKdf;
}): Promise<{ token: string; message: AuthTokenMessage }> {
	if (!Object.prototype.hasOwnProperty.call(AUTH_TOKEN_KDF_CODES, kdf)) {
		throw new Error(`Invalid kdf: ${String(kdf)}`);
	}

	if (duration > AUTH_TOKEN_SPEC.maxAge) {
		throw new Error(
			`Duration exceeds max of ${AUTH_TOKEN_SPEC.maxAge} seconds`,
		);
	}

	const account = privateKeyToAccount(privateKey);
	const validFrom = Math.floor(Date.now() / 1000);
	const validTo = validFrom + duration;
	const nonce = parseInt((Math.random() * 1e16).toString(16).slice(0, 6), 16); // 3 byte random nonce

	const message: AuthTokenMessage = {
		description: AUTH_TOKEN_SPEC.description,
		version: AUTH_TOKEN_VERSION,
		validFrom,
		validTo,
		signer: getAddress(account.address),
		nonce,
		kdf,
	};

	const rawMessage = authTokenMessageToBytes(message, AUTH_TOKEN_VERSION);

	const signature = await account.signMessage({
		message: { raw: rawMessage },
	});

	const signatureAndMessage =
		signature.replace(/^0x/, "") + bytesToHex(rawMessage).replace(/^0x/, "");

	return { token: signatureAndMessage, message };
}

/**
 * Sign an auth token using a username/password pair instead of an explicit
 * private key. The private key is derived deterministically from the
 * credentials, so the same (username, password, version) always maps to the
 * same signer address.
 *
 * `credentialsVersion` picks the derivation: `v1` (`deriveKeyFromCredentials`,
 * the default in 0.x) or `v2` (`deriveKeyFromCredentialsV2`, scrypt). It is not
 * the token format (`message.version`). An account
 * is on exactly one version: the one its current password was set with. The
 * token declares the version in its `kdf` field.
 *
 * The runtime guards below are retained as defense-in-depth: callers may pass
 * untrusted/untyped data (e.g. an HTTP request body) despite the static types.
 * Validation failures throw `AuthTokenError` with a machine-readable `code`
 * (see `AuthTokenErrorCode`).
 */
export async function signAuthTokenFromCredentials({
	username,
	password,
	duration,
	credentialsVersion = CredentialsVersion.V1,
}: {
	username: string;
	password: string;
	duration?: number;
	credentialsVersion?: CredentialsVersion;
}): Promise<{ token: string; message: AuthTokenMessage }> {
	if (
		typeof username !== "string" ||
		typeof password !== "string" ||
		!username ||
		!password
	) {
		throw new AuthTokenError(
			AuthTokenErrorCode.MISSING_FIELDS,
			"Username and password are required",
		);
	}

	if (
		credentialsVersion !== CredentialsVersion.V1 &&
		credentialsVersion !== CredentialsVersion.V2
	) {
		throw new AuthTokenError(
			AuthTokenErrorCode.INVALID_CREDENTIALS_VERSION,
			'credentialsVersion, if provided, must be "v1" or "v2"',
		);
	}

	let validatedDuration: number | undefined;
	if (typeof duration !== "undefined") {
		// Reject NaN, Infinity, fractional, and non-positive values.
		// `signAuthToken` would otherwise accept NaN (NaN > maxAge is false) and
		// produce a token with `validTo = NaN`.
		if (
			typeof duration !== "number" ||
			!Number.isInteger(duration) ||
			duration <= 0
		) {
			throw new AuthTokenError(
				AuthTokenErrorCode.INVALID_DURATION,
				"Duration, if provided, must be a positive integer number of seconds",
			);
		}
		// Checked here, not only in signAuthToken, so a bad request fails before
		// the v2 derivation spends 128 MiB and ~0.3 s on it.
		if (duration > AUTH_TOKEN_SPEC.maxAge) {
			throw new AuthTokenError(
				AuthTokenErrorCode.DURATION_EXCEEDS_MAX,
				`Duration exceeds max of ${AUTH_TOKEN_SPEC.maxAge} seconds`,
			);
		}
		validatedDuration = duration;
	}

	try {
		// Inside the try, so a derivation failure (e.g. the 128 MiB scrypt
		// allocation failing) also surfaces as an AuthTokenError.
		const [privateKey, kdf] =
			credentialsVersion === CredentialsVersion.V2
				? [
						await deriveKeyFromCredentialsV2(username, password),
						AuthTokenKdf.PASSWORD_V2,
					]
				: [
						deriveKeyFromCredentials(username, password),
						AuthTokenKdf.PASSWORD_V1,
					];

		return await signAuthToken({
			privateKey,
			duration: validatedDuration,
			kdf,
		});
	} catch (err) {
		const message =
			err instanceof Error ? err.message : "Failed to generate auth token";
		const code = message.startsWith("Duration exceeds max")
			? AuthTokenErrorCode.DURATION_EXCEEDS_MAX
			: AuthTokenErrorCode.TOKEN_FAILED;
		throw new AuthTokenError(code, message);
	}
}

/**
 * Check a token's signature, format and validity window. Accepts every format
 * in AUTH_TOKEN_VERSIONS (1 and 2). It does not check that the signer is
 * authorized: that is the server's job.
 */
export function verifyAuthToken(authToken: string): {
	isValid: boolean;
	code: AuthTokenCode;
} {
	// signature is first: 64 char r, 64 char s, 2 char v
	const signature = ("0x" +
		authToken.slice(0, AUTH_TOKEN_SIGNATURE_HEX_LENGTH)) as Hex;
	const rawMessage = ("0x" +
		authToken.slice(AUTH_TOKEN_SIGNATURE_HEX_LENGTH)) as Hex;
	const message = parseAuthToken(authToken);
	const format = authTokenFormatForLength(authToken.length);
	const spec = format ? AUTH_TOKEN_VERSIONS[format] : undefined;
	const epochNow = Math.floor(Date.now() / 1000);

	let code: AuthTokenCode = AuthTokenCode.VALID;

	const isValidSignature = verifyMessage({
		address: message.signer,
		message: {
			raw: rawMessage,
		},
		signature,
	});

	// tests are done in negation to make them easier to reason about
	if (!isValidSignature) {
		code = AuthTokenCode.INVALID_SIGNATURE;
	} else if (!spec || message.version !== format) {
		// the version byte must name the layout the token's length implies
		code = AuthTokenCode.INVALID_VERSION;
	} else if (
		!(
			message.description === spec.description &&
			message.validFrom < message.validTo &&
			// nonce must be 3-byte unsigned integer
			message.nonce >= 0 &&
			message.nonce <= 0xffffff &&
			// format 2 must carry a known kdf code
			(format === 1 || message.kdf !== undefined)
		)
	) {
		code = AuthTokenCode.MALFORMED_TOKEN;
	} else if (!(epochNow >= message.validFrom)) {
		code = AuthTokenCode.NOT_YET_VALID;
	} else if (!(epochNow <= message.validTo)) {
		code = AuthTokenCode.EXPIRED;
	} else if (!(message.validTo - message.validFrom <= spec.maxAge)) {
		code = AuthTokenCode.DURATION_EXCEEDS_MAX;
	}

	return { isValid: code === AuthTokenCode.VALID, code };
}

/**
 * Decode a token without checking it. A format 1 token is 258 hex characters
 * and has no `kdf`; a format 2 token is 260 and has one. Throws on any other
 * length or on a non-hex character.
 */
export function parseAuthToken(authToken: string): AuthTokenMessage {
	const format =
		typeof authToken === "string"
			? authTokenFormatForLength(authToken.length)
			: undefined;

	if (!authToken || !format || !/^[0-9a-f]+$/i.test(authToken)) {
		const lengths = Object.values(AUTH_TOKEN_VERSIONS)
			.map(({ tokenLength }) => tokenLength)
			.join(" or ");

		throw new Error(
			`Invalid auth token, must be ${lengths} character hex string without 0x prefix`,
		);
	}

	return authTokenBytesToMessage(
		hexToBytes(
			("0x" + authToken.slice(AUTH_TOKEN_SIGNATURE_HEX_LENGTH)) as Hex,
		),
		format,
	);
}
