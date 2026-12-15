import { utf8ToBytes } from "@noble/hashes/utils.js";
import { bytesToHex } from "viem";
import { afterEach, describe, expect, test, vi } from "vitest";
import {
	LEGACY_PRIVATE_KEY_KDF_CODE,
	PRIVATE_KEY_KDF_CODE,
} from "../constants";
import {
	AuthTokenCode,
	AuthTokenKdf,
	CREDENTIAL_VERSIONS,
	CredentialStatus,
	credentialVersionByKdfCode,
	currentCredentialVersion,
	deriveKey,
	deriveKeyFromCredentials,
	kdfCode,
	kdfFromCode,
	parseAuthToken,
	signAuthToken,
	supportedCredentialVersions,
	verifyAuthToken,
} from "../index";
import { scrypt as nobleScrypt } from "../scrypt";
import { scrypt as nativeScrypt } from "../scrypt.node";
import {
	authTokenMessageToBytes,
	kdfFromCode as utilsKdfFromCode,
} from "../utils";

const PRIVATE_KEY =
	"0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" as const;
const SCRYPT_TIMEOUT = 30_000;

describe("credential version registry", () => {
	test("versions are 1, 2, … in order, each with kdf password-v<n> and byte n", () => {
		CREDENTIAL_VERSIONS.forEach((entry, index) => {
			expect(entry.version).toBe(index + 1);
			expect(entry.kdf).toBe(`password-v${entry.version}`);
			expect(entry.kdfCode).toBe(entry.version);
		});
	});

	test("exactly one version is current", () => {
		expect(
			CREDENTIAL_VERSIONS.filter(
				(entry) => entry.status === CredentialStatus.CURRENT,
			),
		).toHaveLength(1);
	});

	// The private-key byte and its 0.4.0 alias must never name a password version.
	test("no password version uses byte 0 or the legacy private-key byte 3", () => {
		for (const entry of CREDENTIAL_VERSIONS) {
			expect(entry.kdfCode).not.toBe(PRIVATE_KEY_KDF_CODE);
			expect(entry.kdfCode).not.toBe(LEGACY_PRIVATE_KEY_KDF_CODE);
		}
	});

	test("0.5.0: v2 is current and v1 is deprecated", () => {
		expect(currentCredentialVersion().version).toBe(2);
		expect(
			supportedCredentialVersions().map(({ version, status }) => [
				version,
				status,
			]),
		).toEqual([
			[2, CredentialStatus.CURRENT],
			[1, CredentialStatus.DEPRECATED],
		]);
	});

	test("the registry is frozen", () => {
		expect(Object.isFrozen(CREDENTIAL_VERSIONS)).toBe(true);
		expect(Object.isFrozen(CREDENTIAL_VERSIONS[0])).toBe(true);
	});

	test("deriveKey(1) is the v1 keccak derivation", async () => {
		expect(await deriveKey(1, "alice", "password123")).toBe(
			deriveKeyFromCredentials("alice", "password123"),
		);
	});

	test(
		"deriveKey(2) matches the v2 test vector",
		async () => {
			expect(await deriveKey(2, "alice", "password123")).toBe(
				"0x002207f518f2216d1853b1ef8daca51f4a66df0a828be3d7918559d4500d9831",
			);
		},
		SCRYPT_TIMEOUT,
	);

	test("deriveKey refuses an unknown version", async () => {
		await expect(deriveKey(99, "alice", "password123")).rejects.toThrow(
			"Unknown credential version: 99",
		);
	});
});

describe("kdf codes", () => {
	test("privateKey is byte 0; password version n is byte n", () => {
		expect(kdfCode(AuthTokenKdf.PRIVATE_KEY)).toBe(0);
		expect(kdfCode(AuthTokenKdf.PASSWORD_V1)).toBe(1);
		expect(kdfCode(AuthTokenKdf.PASSWORD_V2)).toBe(2);
		expect(kdfCode("password-v99")).toBeUndefined();
	});

	test("bytes 0 and 3 both read as privateKey; 1 and 2 as their versions", () => {
		expect(kdfFromCode(0)).toBe(AuthTokenKdf.PRIVATE_KEY);
		expect(kdfFromCode(3)).toBe(AuthTokenKdf.PRIVATE_KEY);
		expect(kdfFromCode(1)).toBe(AuthTokenKdf.PASSWORD_V1);
		expect(kdfFromCode(2)).toBe(AuthTokenKdf.PASSWORD_V2);
		expect(kdfFromCode(9)).toBeUndefined();
		expect(credentialVersionByKdfCode(2)?.version).toBe(2);
	});

	// 0.4.0 exported kdfFromCode from lib/utils.js; deep imports must keep working.
	test("utils still exports kdfFromCode, the registry's function", () => {
		expect(utilsKdfFromCode).toBe(kdfFromCode);
	});

	test("signAuthToken writes byte 00 for a private key", async () => {
		const { token, message } = await signAuthToken({ privateKey: PRIVATE_KEY });

		expect(token.slice(-2)).toBe("00");
		expect(message.kdf).toBe(AuthTokenKdf.PRIVATE_KEY);
		expect(verifyAuthToken(token).isValid).toBe(true);
	});

	// A token signed by api-auth 0.4.0, which wrote byte 3 for a private key.
	test("a token with the 0.4.0 private-key byte 03 verifies and reads as privateKey", async () => {
		const { privateKeyToAccount } = await import("viem/accounts");
		const validFrom = Math.floor(Date.now() / 1000);
		const message = {
			description: "Chronicle API token",
			version: 2,
			validFrom,
			validTo: validFrom + 60,
			signer: privateKeyToAccount(PRIVATE_KEY).address,
			nonce: 1234,
			kdf: AuthTokenKdf.PRIVATE_KEY,
		};
		const bytes = authTokenMessageToBytes(message, 2);
		bytes[bytes.length - 1] = LEGACY_PRIVATE_KEY_KDF_CODE;
		const signature = await privateKeyToAccount(PRIVATE_KEY).signMessage({
			message: { raw: bytes },
		});
		const token = signature.slice(2) + bytesToHex(bytes).slice(2);

		expect(parseAuthToken(token).kdf).toBe(AuthTokenKdf.PRIVATE_KEY);
		expect(verifyAuthToken(token)).toEqual({
			isValid: true,
			code: AuthTokenCode.VALID,
		});
	});
});

describe("nonce", () => {
	afterEach(() => {
		vi.restoreAllMocks();
	});

	test("comes from crypto.getRandomValues", async () => {
		const spy = vi
			.spyOn(globalThis.crypto, "getRandomValues")
			.mockImplementation(<T extends ArrayBufferView | null>(array: T) => {
				(array as unknown as Uint8Array).set([0x12, 0x34, 0x56]);
				return array;
			});

		const { message } = await signAuthToken({ privateKey: PRIVATE_KEY });

		expect(spy).toHaveBeenCalled();
		expect(message.nonce).toBe(0x123456);
	});

	test("covers the full 3-byte range", async () => {
		vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(
			<T extends ArrayBufferView | null>(array: T) => {
				(array as unknown as Uint8Array).set([0xff, 0xff, 0xff]);
				return array;
			},
		);

		const { token, message } = await signAuthToken({ privateKey: PRIVATE_KEY });

		expect(message.nonce).toBe(0xffffff);
		expect(verifyAuthToken(token).isValid).toBe(true);
	});
});

describe("scrypt implementations", () => {
	const password = utf8ToBytes("pässwörd 🔑");
	const salt = utf8ToBytes("Chronicle API Auth v2 salt: café");

	test("native and noble give the same bytes at small parameters", async () => {
		const params = { N: 1024, r: 8, p: 1, dkLen: 32 };

		expect(await nativeScrypt(password, salt, params)).toEqual(
			await nobleScrypt(password, salt, params),
		);
	});

	test(
		"native and noble give the same bytes at the v2 parameters",
		async () => {
			const params = { N: 2 ** 17, r: 8, p: 1, dkLen: 32 };

			expect(await nativeScrypt(password, salt, params)).toEqual(
				await nobleScrypt(password, salt, params),
			);
		},
		SCRYPT_TIMEOUT,
	);
});
