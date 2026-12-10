import { scryptSync } from "node:crypto";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, test } from "vitest";
import {
	AuthTokenCode,
	AuthTokenError,
	AuthTokenErrorCode,
	AuthTokenKdf,
	CREDENTIALS_V2_SCRYPT_PARAMS,
	credentialsV2Salt,
	deriveKeyFromCredentials,
	deriveKeyFromCredentialsV2,
	normalizeUsername,
	signAuthTokenFromCredentials,
	verifyAuthToken,
} from "../index";

// Each v2 derivation is a 128 MiB scrypt (~0.3 s), so give those tests room.
const SCRYPT_TIMEOUT = 20_000;

// Several cases below deliberately pass inputs that violate the static types
// to exercise the runtime guards; cast through this alias to keep them honest.
type Credentials = Parameters<typeof signAuthTokenFromCredentials>[0];

describe("username normalization", () => {
	test("lowercases the username", () => {
		expect(normalizeUsername("Alice")).toBe("alice");
	});

	test("applies Unicode NFC normalization", () => {
		// "caf\u00e9" as NFD ("e" + combining acute U+0301) normalizes to NFC (U+00E9)
		expect(normalizeUsername("cafe\u0301")).toBe("caf\u00e9");
	});

	test("does not trim whitespace", () => {
		expect(normalizeUsername(" alice ")).toBe(" alice ");
	});
});

describe("key derivation from credentials", () => {
	test("derives a deterministic 32-byte private key", () => {
		const key = deriveKeyFromCredentials("alice", "password123");

		expect(key).toMatch(/^0x[0-9a-f]{64}$/);
		expect(deriveKeyFromCredentials("alice", "password123")).toBe(key);
	});

	test("usernames differing only by case derive the same key", () => {
		expect(deriveKeyFromCredentials("Alice", "password123")).toBe(
			deriveKeyFromCredentials("alice", "password123"),
		);
	});

	test("passwords are case sensitive", () => {
		expect(deriveKeyFromCredentials("alice", "Password123")).not.toBe(
			deriveKeyFromCredentials("alice", "password123"),
		);
	});

	test("username/password boundary shifts derive different keys", () => {
		expect(deriveKeyFromCredentials("alice", "bobpass")).not.toBe(
			deriveKeyFromCredentials("alicebob", "pass"),
		);
	});
});

describe("signAuthTokenFromCredentials", () => {
	test("signs a verifiable token whose signer matches the derived key", async () => {
		const { token, message } = await signAuthTokenFromCredentials({
			username: "alice",
			password: "password123",
		});

		const { isValid, code } = verifyAuthToken(token);
		expect(isValid).toBe(true);
		expect(code).toBe(AuthTokenCode.VALID);

		const account = privateKeyToAccount(
			deriveKeyFromCredentials("alice", "password123"),
		);
		expect(message.signer).toBe(account.address);
	});

	test("accepts an explicit duration", async () => {
		const { message } = await signAuthTokenFromCredentials({
			username: "alice",
			password: "password123",
			duration: 60,
		});

		expect(message.validTo - message.validFrom).toBe(60);
	});

	test.each([
		["missing username", { password: "password123" }],
		["missing password", { username: "alice" }],
		["empty username", { username: "", password: "password123" }],
		["empty password", { username: "alice", password: "" }],
		["non-string username", { username: 1, password: "password123" }],
	])("rejects %s with MISSING_FIELDS", async (_label, credentials) => {
		await expect(
			signAuthTokenFromCredentials(credentials as Credentials),
		).rejects.toMatchObject({
			name: "AuthTokenError",
			code: AuthTokenErrorCode.MISSING_FIELDS,
		});
	});

	test.each([
		["NaN", NaN],
		["Infinity", Infinity],
		["fractional", 1.5],
		["zero", 0],
		["negative", -60],
		["string", "60"],
	])("rejects %s duration with INVALID_DURATION", async (_label, duration) => {
		await expect(
			signAuthTokenFromCredentials({
				username: "alice",
				password: "password123",
				duration,
			} as Credentials),
		).rejects.toMatchObject({
			name: "AuthTokenError",
			code: AuthTokenErrorCode.INVALID_DURATION,
		});
	});

	test("rejects a too-long duration before running the v2 derivation", async () => {
		const started = performance.now();

		await expect(
			signAuthTokenFromCredentials({
				username: "alice",
				password: "password123",
				credentialsVersion: "v2",
				duration: 1e9,
			}),
		).rejects.toMatchObject({
			name: "AuthTokenError",
			code: AuthTokenErrorCode.DURATION_EXCEEDS_MAX,
		});
		// a v2 derivation takes ~300 ms; the early check returns at once
		expect(performance.now() - started).toBeLessThan(100);
	});

	test("rejects a duration greater than max with DURATION_EXCEEDS_MAX", async () => {
		await expect(
			signAuthTokenFromCredentials({
				username: "alice",
				password: "password123",
				duration: 1e9,
			}),
		).rejects.toMatchObject({
			name: "AuthTokenError",
			code: AuthTokenErrorCode.DURATION_EXCEEDS_MAX,
		});
	});

	test("AuthTokenError serializes to a JSON API error shape", () => {
		const error = new AuthTokenError(
			AuthTokenErrorCode.TOKEN_FAILED,
			"something broke",
		);

		expect(error.toJSON()).toEqual({
			error: true,
			code: AuthTokenErrorCode.TOKEN_FAILED,
			message: "something broke",
		});
	});
});

describe("v1 key derivation test vectors", () => {
	// Fixed: v1 must stay byte-identical, or every v1 account moves address.
	test.each([
		["alice", "password123", "0xC76A24EA44f34CB0a8fB1eA6ecAE8949748430d7"],
		["bob", "password123", "0x4129C17832e6D65505F43B00A17702f659918d84"],
		[
			"caf\u00e9",
			"p\u00e4ssw\u00f6rd \u{1F511}",
			"0xa1E94539F89acbe9F837DE7C7229f2517503412F",
		],
	])("(%s, %s) -> %s", (username, password, address) => {
		expect(
			privateKeyToAccount(deriveKeyFromCredentials(username, password)).address,
		).toBe(address);
	});
});

describe("v2 key derivation (scrypt)", () => {
	test("uses scrypt N=2^17, r=8, p=1, dkLen=32", () => {
		expect(CREDENTIALS_V2_SCRYPT_PARAMS).toEqual({
			N: 131072,
			r: 8,
			p: 1,
			dkLen: 32,
		});
	});

	test("salt is the domain-separated, normalised username", () => {
		expect(credentialsV2Salt("Caf\u0065\u0301")).toBe(
			"Chronicle API Auth v2 salt: caf\u00e9",
		);
	});

	test.each([
		[
			"alice",
			"password123",
			"0x002207f518f2216d1853b1ef8daca51f4a66df0a828be3d7918559d4500d9831",
			"0xc079bC662a5228bDEB5821b087FC36795c5235A8",
		],
		[
			"bob",
			"password123",
			"0xa68d33ddc0a327e9257935ed3546799946a475c4179b8e792062a8a19a04fc91",
			"0x95a46851b2E47E573931FcFaf9a488d85956A003",
		],
		[
			"caf\u00e9",
			"p\u00e4ssw\u00f6rd \u{1F511}",
			"0x4623e64e3d5c058bd9d5d4f136ceb5c80733059ab28bc2497f0d118f3a18575d",
			"0xd983DCa35F6BBE99f0ECA10C5C15a7DFdC5BDaa0",
		],
	])(
		"test vector (%s, %s)",
		async (username, password, key, address) => {
			const derived = await deriveKeyFromCredentialsV2(username, password);

			expect(derived).toBe(key);
			expect(privateKeyToAccount(derived).address).toBe(address);
		},
		SCRYPT_TIMEOUT,
	);

	test(
		"matches Node's native scrypt byte for byte",
		async () => {
			const { N, r, p, dkLen } = CREDENTIALS_V2_SCRYPT_PARAMS;
			const native = scryptSync(
				"p\u00e4ssw\u00f6rd \u{1F511}",
				credentialsV2Salt("caf\u00e9"),
				dkLen,
				{ N, r, p, maxmem: 256 * 1024 * 1024 },
			);

			expect(
				await deriveKeyFromCredentialsV2(
					"caf\u00e9",
					"p\u00e4ssw\u00f6rd \u{1F511}",
				),
			).toBe("0x" + native.toString("hex"));
		},
		SCRYPT_TIMEOUT,
	);

	test(
		"usernames differing only by case derive the same key",
		async () => {
			expect(await deriveKeyFromCredentialsV2("Alice", "password123")).toBe(
				await deriveKeyFromCredentialsV2("alice", "password123"),
			);
		},
		SCRYPT_TIMEOUT,
	);

	test(
		"differs from v1 for the same credentials",
		async () => {
			expect(await deriveKeyFromCredentialsV2("alice", "password123")).not.toBe(
				deriveKeyFromCredentials("alice", "password123"),
			);
		},
		SCRYPT_TIMEOUT,
	);
});

describe("signAuthTokenFromCredentials versions", () => {
	test("defaults to v1 and declares password-v1", async () => {
		const { token, message } = await signAuthTokenFromCredentials({
			username: "alice",
			password: "password123",
		});

		expect(message.kdf).toBe(AuthTokenKdf.PASSWORD_V1);
		expect(message.signer).toBe("0xC76A24EA44f34CB0a8fB1eA6ecAE8949748430d7");
		expect(verifyAuthToken(token).isValid).toBe(true);
	});

	test(
		"version v2 signs with the scrypt key and declares password-v2",
		async () => {
			const { token, message } = await signAuthTokenFromCredentials({
				username: "Alice",
				password: "password123",
				credentialsVersion: "v2",
			});

			expect(message.kdf).toBe(AuthTokenKdf.PASSWORD_V2);
			expect(message.signer).toBe("0xc079bC662a5228bDEB5821b087FC36795c5235A8");
			expect(verifyAuthToken(token).isValid).toBe(true);
		},
		SCRYPT_TIMEOUT,
	);

	test.each([["v3"], [""], [2]])(
		"rejects credentialsVersion %j with INVALID_CREDENTIALS_VERSION",
		async (credentialsVersion) => {
			await expect(
				signAuthTokenFromCredentials({
					username: "alice",
					password: "password123",
					credentialsVersion,
				} as Credentials),
			).rejects.toMatchObject({
				name: "AuthTokenError",
				code: AuthTokenErrorCode.INVALID_CREDENTIALS_VERSION,
			});
		},
	);
});
