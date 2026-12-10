import { bytesToHex, Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, test } from "vitest";
import {
	AuthTokenCode,
	AuthTokenKdf,
	type AuthTokenMessage,
	parseAuthToken,
	signAuthToken,
	verifyAuthToken,
} from "../index";
import { authTokenMessageToBytes } from "../utils";

const PRIVATE_KEY =
	"0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" as const;
const SIGNER = "0xFCAd0B19bB29D4674531d6f115237E16AfCE377c" as const;

/** Sign raw message bytes the way signAuthToken does, so a test can build any layout. */
async function signRaw(raw: Uint8Array): Promise<string> {
	const signature = await privateKeyToAccount(PRIVATE_KEY).signMessage({
		message: { raw },
	});

	return signature.replace(/^0x/, "") + bytesToHex(raw).replace(/^0x/, "");
}

function freshMessage(
	overrides: Partial<AuthTokenMessage> = {},
): AuthTokenMessage {
	const validFrom = Math.floor(Date.now() / 1000);

	return {
		description: "Chronicle API token",
		version: 2,
		validFrom,
		validTo: validFrom + 60,
		signer: SIGNER,
		nonce: 1234,
		kdf: AuthTokenKdf.PRIVATE_KEY,
		...overrides,
	};
}

describe("authentication tokens", () => {
	test("signAuthToken accepts a 32-byte 0x-prefixed hex string as a private key", async () => {
		const { token, message } = await signAuthToken({
			privateKey:
				"0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		});

		expect(message).toHaveProperty("description", "Chronicle API token");
		expect(message).toHaveProperty("version", 2);
		expect(message).toHaveProperty("kdf", AuthTokenKdf.PRIVATE_KEY);
		expect(message).toHaveProperty("validFrom");
		expect(message).toHaveProperty("validTo");
		expect(message).toHaveProperty(
			"signer",
			"0xFCAd0B19bB29D4674531d6f115237E16AfCE377c",
		);
		expect(message).toHaveProperty("nonce");

		expect(message.validFrom).toBeTypeOf("number");
		expect(message.validFrom).toBeLessThanOrEqual(
			Math.floor(Date.now() / 1000),
		);
		expect(message.validTo).toBeTypeOf("number");
		expect(message.validTo).toBeGreaterThan(message.validFrom);
		expect(message.nonce).toBeGreaterThanOrEqual(0);
		expect(message.nonce).toBeLessThanOrEqual(0xffffff);
		expect(token).toBeTypeOf("string");
		expect(token).toHaveLength(260);
	});

	test("signAuthToken fails when given a duration greater than max", async () => {
		await expect(
			signAuthToken({
				privateKey:
					"0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				duration: 1e9,
			}),
		).rejects.toThrow("Duration exceeds max");

		expect.assertions(1);
	});

	test("signAuthToken does not accept an invalid private key", async () => {
		await expect(
			signAuthToken({ privateKey: "0x12345" as Hex }),
		).rejects.toThrow(
			"invalid private key, expected hex or 32 bytes, got string",
		);

		expect.assertions(1);
	});

	test("verifyAuthToken reports an authentication token with a duration that exceeds maximum allowed", () => {
		const authToken =
			"8d598d2f46dabfb566c7048238413d79420823a37bddd96bc3c24a5d3e28ff367145fc90ebd5140613e427afe2ac0cde2b59fa4bd9cd387a3e766ccf5dbe91791b4368726f6e69636c652041504920746f6b656e00000000000000000000000000016733553a6dc1ccc4fcad0b19bb29d4674531d6f115237e16afce377c2d57be";
		const { isValid, code } = verifyAuthToken(authToken);

		expect(isValid).toBe(false);
		expect(code).toBe(AuthTokenCode.DURATION_EXCEEDS_MAX);
	});

	test("verifyAuthToken reports an authentication token with an invalid version", () => {
		const authToken =
			"35f78febea5a116d77eb67b3f674c05157047eaf3fe6ab4b288dc44ed5aa7bc01f04a3c24f2c1bb73a352e9176144eb7e3a7e322990cbec0003ebf7503880fe61b4368726f6e69636c652041504920746f6b656e00000000000000000000000000006733565f67335669fcad0b19bb29d4674531d6f115237e16afce377c2138b6";
		const { isValid, code } = verifyAuthToken(authToken);

		expect(isValid).toBe(false);
		expect(code).toBe(AuthTokenCode.INVALID_VERSION);
	});

	test("verifyAuthToken reports an expired authentication token", () => {
		const authToken =
			"a5bb59c2aef82cfcf1ed284fe520fcb73cdefa4cd63e2e2e16aca65706328e2a0f0ac6bca7b6b8e7de06aa879f39f2376dba014950371c5f652c341e2b57ff321b4368726f6e69636c652041504920746f6b656e0000000000000000000000000001673349d7673349e1fcad0b19bb29d4674531d6f115237e16afce377c1f551d";
		const { isValid, code } = verifyAuthToken(authToken);

		expect(isValid).toBe(false);
		expect(code).toBe(AuthTokenCode.EXPIRED);
	});

	test("verifyAuthToken reports a not-yet-valid authentication token", () => {
		const authToken =
			"0b56ed8e0f2d47d62764db6e2779ae4c8753d4dd1e4ce8ab2dc1eb4c5571ecdd3e676025e793bdb866c0d85302652d19f5e94acf91fb4c43281de9e1ca45f71f1c4368726f6e69636c652041504920746f6b656e00000000000000000000000000016dc2f0596dc2f063fcad0b19bb29d4674531d6f115237e16afce377c176e12";
		const { isValid, code } = verifyAuthToken(authToken);

		expect(isValid).toBe(false);
		expect(code).toBe(AuthTokenCode.NOT_YET_VALID);
	});

	test("verifyAuthToken reports an invalid signature authentication token", () => {
		const authToken =
			"000000c2aef82cfcf1ed284fe520fcb73cdefa4cd63e2e2e16aca65706328e2a0f0ac6bca7b6b8e7de06aa879f39f2376dba014950371c5f652c341e2b57ff321b4368726f6e69636c652041504920746f6b656e0000000000000000000000000001673349d7673349e1fcad0b19bb29d4674531d6f115237e16afce377c1f551d";
		const { isValid, code } = verifyAuthToken(authToken);

		expect(isValid).toBe(false);
		expect(code).toBe(AuthTokenCode.INVALID_SIGNATURE);
	});

	test("verifyAuthToken reports a malformed authentication token (invalid description)", () => {
		const authToken =
			"6411237a560b071f07bc97f1c27918a439143ec2c2f0d9848ad2204196ed2a47045aa3258a3ad6cbebf4883b63036aca906ba039fc727aac4477ee386981fa0b1c4576696c20746f6b656e206465736372697074696f6e000000000000000000000167336a8667336a90fcad0b19bb29d4674531d6f115237e16afce377c605078";
		const { isValid, code } = verifyAuthToken(authToken);

		expect(isValid).toBe(false);
		expect(code).toBe(AuthTokenCode.MALFORMED_TOKEN);
	});

	test("verifyAuthToken reports a malformed authentication token (validFrom is later than validTo)", () => {
		const authToken =
			"ce501f3893d8f757a9bc9940067393d54b4bc077290fd2ea2cb7b891a8c1e8e25542d0f5e049be43b97bb3dd873134a27fdab9db7723448ec13fe06e7e9ffa101c4368726f6e69636c652041504920746f6b656e00000000000000000000000000016743bb606734792afcad0b19bb29d4674531d6f115237e16afce377c1ff25a";
		const { isValid, code } = verifyAuthToken(authToken);

		expect(isValid).toBe(false);
		expect(code).toBe(AuthTokenCode.MALFORMED_TOKEN);
	});

	test("parseAuthToken properly parses an auth token", () => {
		const authToken =
			"868ba742ab1ca3b443b8e2b223b056136b7d109c7f38ecf78cd09425811f3a763d29443856d29bf60ee6ed85b852dd0aa8b774fef33ae20ebee62266767ab1421b4368726f6e69636c652041504920746f6b656e000000000000000000000000000167347a7467347a7efcad0b19bb29d4674531d6f115237e16afce377c19c016";

		const parsedToken = parseAuthToken(authToken);

		expect(parsedToken).toHaveProperty("description", "Chronicle API token");
		expect(parsedToken).toHaveProperty("version", 1);
		expect(parsedToken).toHaveProperty("validFrom", 1731492468);
		expect(parsedToken).toHaveProperty("validTo", 1731492478);
		expect(parsedToken).toHaveProperty(
			"signer",
			"0xFCAd0B19bB29D4674531d6f115237E16AfCE377c",
		);
		expect(parsedToken).toHaveProperty("nonce", 1687574);
	});

	test("parseAuthToken properly throws an Error on invalid auth token", () => {
		const authToken = "0xfeeddeadbeefdecafc0ffee";

		expect(() => parseAuthToken(authToken)).toThrow();
	});

	test("signAuthToken, verifyAuthToken, and parseAuthToken all work together properly", async () => {
		const privateKey =
			"0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
		const { token, message } = await signAuthToken({ privateKey });
		const { isValid, code } = verifyAuthToken(token);
		const parsedToken = parseAuthToken(token);

		expect(isValid).toBe(true);
		expect(code).toBe(AuthTokenCode.VALID);
		expect(parsedToken).toEqual(message);
	});
});

describe("token format 2 (kdf)", () => {
	test.each(Object.values(AuthTokenKdf))(
		"signAuthToken signs kdf %s into the token",
		async (kdf) => {
			const { token, message } = await signAuthToken({
				privateKey: PRIVATE_KEY,
				kdf,
			});

			expect(message.kdf).toBe(kdf);
			expect(verifyAuthToken(token)).toEqual({
				isValid: true,
				code: AuthTokenCode.VALID,
			});
			expect(parseAuthToken(token)).toEqual(message);
		},
	);

	test("signAuthToken rejects an unknown kdf", async () => {
		await expect(
			signAuthToken({
				privateKey: PRIVATE_KEY,
				kdf: "toString" as AuthTokenKdf,
			}),
		).rejects.toThrow("Invalid kdf");
	});

	test("a changed kdf byte breaks the signature", async () => {
		const { token } = await signAuthToken({
			privateKey: PRIVATE_KEY,
			kdf: AuthTokenKdf.PRIVATE_KEY,
		});
		// last byte is the kdf: 03 (privateKey) -> 01 (password-v1)
		const tampered = token.slice(0, -2) + "01";

		expect(parseAuthToken(tampered).kdf).toBe(AuthTokenKdf.PASSWORD_V1);
		expect(verifyAuthToken(tampered).code).toBe(
			AuthTokenCode.INVALID_SIGNATURE,
		);
	});

	test("a freshly signed format 1 token still verifies, without a kdf", async () => {
		const message = freshMessage({ version: 1, kdf: undefined });
		const token = await signRaw(authTokenMessageToBytes(message, 1));

		expect(token).toHaveLength(258);
		expect(verifyAuthToken(token)).toEqual({
			isValid: true,
			code: AuthTokenCode.VALID,
		});
		expect(parseAuthToken(token)).toEqual(message);
		expect(parseAuthToken(token)).not.toHaveProperty("kdf");
	});

	test("a format 2 layout with version byte 1 is INVALID_VERSION", async () => {
		const token = await signRaw(
			authTokenMessageToBytes(freshMessage({ version: 1 }), 2),
		);

		expect(verifyAuthToken(token).code).toBe(AuthTokenCode.INVALID_VERSION);
	});

	test("a format 1 layout with version byte 2 is INVALID_VERSION", async () => {
		const token = await signRaw(
			authTokenMessageToBytes(freshMessage({ version: 2, kdf: undefined }), 1),
		);

		expect(verifyAuthToken(token).code).toBe(AuthTokenCode.INVALID_VERSION);
	});

	test("an unknown kdf code is MALFORMED_TOKEN and parses without a kdf", async () => {
		const format1 = authTokenMessageToBytes(
			freshMessage({ kdf: undefined }),
			1,
		);
		const token = await signRaw(Uint8Array.from([...format1, 9]));

		expect(token).toHaveLength(260);
		expect(parseAuthToken(token)).not.toHaveProperty("kdf");
		expect(verifyAuthToken(token).code).toBe(AuthTokenCode.MALFORMED_TOKEN);
	});

	test("parseAuthToken rejects a length between the two formats", () => {
		expect(() => parseAuthToken("0".repeat(259))).toThrow(
			"must be 258 or 260 character",
		);
	});

	test("a 0x-prefixed format 1 token is rejected, not read as format 2", async () => {
		const token = await signRaw(
			authTokenMessageToBytes(freshMessage({ version: 1, kdf: undefined }), 1),
		);

		expect(() => parseAuthToken("0x" + token)).toThrow("without 0x prefix");
		expect(() => verifyAuthToken("0x" + token)).toThrow("without 0x prefix");
	});

	test("parseAuthToken rejects a non-hex character", async () => {
		const { token } = await signAuthToken({ privateKey: PRIVATE_KEY });

		expect(() => parseAuthToken(token.slice(0, -1) + "g")).toThrow(
			"must be 258 or 260 character hex string",
		);
	});
});
