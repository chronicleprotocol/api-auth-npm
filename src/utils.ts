import {
	bytesToHex,
	bytesToNumber,
	bytesToString,
	getAddress,
	numberToBytes,
	stringToBytes,
	type Hex,
} from "viem";
import {
	AUTH_TOKEN_KDF_CODES,
	AUTH_TOKEN_VERSIONS,
	type AuthTokenKdf,
	type AuthTokenVersion,
} from "./constants.js";
import { AuthTokenMessage } from "./types.js";

export function ensure0xPrefix(str: Hex | string): Hex {
	return str.startsWith("0x") ? (str as Hex) : (("0x" + str) as Hex);
}

export function strip0xPrefix(str: Hex | string): string {
	return str.replace(/^0x/, "");
}

/** The token format a token of this length uses, or undefined if no format has that length. */
export function authTokenFormatForLength(
	length: number,
): AuthTokenVersion | undefined {
	for (const [version, spec] of Object.entries(AUTH_TOKEN_VERSIONS)) {
		if (spec.tokenLength === length) {
			return Number(version) as AuthTokenVersion;
		}
	}

	return undefined;
}

export function kdfFromCode(code: number): AuthTokenKdf | undefined {
	for (const [kdf, kdfCode] of Object.entries(AUTH_TOKEN_KDF_CODES)) {
		if (kdfCode === code) {
			return kdf as AuthTokenKdf;
		}
	}

	return undefined;
}

/**
 * Serialize a message in the layout of `format`. The `version` field is
 * written as given, so a test can build a token whose version byte disagrees
 * with its layout.
 */
export function authTokenMessageToBytes(
	message: AuthTokenMessage,
	format: AuthTokenVersion = 1,
) {
	const { fieldSizes } = AUTH_TOKEN_VERSIONS[1];
	const bytes = [
		...stringToBytes(message.description, { size: fieldSizes.description }),
		...numberToBytes(message.version, { size: fieldSizes.version }),
		...numberToBytes(message.validFrom, { size: fieldSizes.validFrom }),
		...numberToBytes(message.validTo, { size: fieldSizes.validTo }),
		...numberToBytes(BigInt(message.signer), { size: fieldSizes.signer }),
		...numberToBytes(message.nonce, { size: fieldSizes.nonce }),
	];

	if (format === 2) {
		if (
			!message.kdf ||
			!Object.prototype.hasOwnProperty.call(AUTH_TOKEN_KDF_CODES, message.kdf)
		) {
			throw new Error(`Invalid kdf: ${String(message.kdf)}`);
		}

		bytes.push(
			...numberToBytes(AUTH_TOKEN_KDF_CODES[message.kdf], {
				size: AUTH_TOKEN_VERSIONS[2].fieldSizes.kdf,
			}),
		);
	}

	return Uint8Array.from(bytes);
}

/** Decode a message in the layout of `format`. */
export function authTokenBytesToMessage(
	bytes: Uint8Array,
	format: AuthTokenVersion = 1,
): AuthTokenMessage {
	const { fieldSizes } = AUTH_TOKEN_VERSIONS[1];
	let pointer = 0;
	const take = (size: number) => bytes.slice(pointer, (pointer += size));

	const message: AuthTokenMessage = {
		description: bytesToString(take(fieldSizes.description)).replace(
			/\x00+$/,
			"",
		),
		version: bytesToNumber(take(fieldSizes.version)),
		validFrom: bytesToNumber(take(fieldSizes.validFrom)),
		validTo: bytesToNumber(take(fieldSizes.validTo)),
		signer: getAddress(bytesToHex(take(fieldSizes.signer))),
		nonce: bytesToNumber(take(fieldSizes.nonce)),
	};

	if (format === 2) {
		const kdf = kdfFromCode(
			bytesToNumber(take(AUTH_TOKEN_VERSIONS[2].fieldSizes.kdf)),
		);

		if (kdf) {
			message.kdf = kdf;
		}
	}

	return message;
}
