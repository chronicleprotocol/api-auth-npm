import { expect, test } from "vitest";
import * as mod from "../index";

test("exports", () => {
	expect(mod.signAuthToken).toBeTypeOf("function");
	expect(mod.signAuthTokenFromCredentials).toBeTypeOf("function");
	expect(mod.deriveKeyFromCredentials).toBeTypeOf("function");
	expect(mod.normalizeUsername).toBeTypeOf("function");
	expect(mod.deriveKeyFromCredentialsV2).toBeTypeOf("function");
	expect(mod.credentialsV2Salt).toBeTypeOf("function");
	expect(mod.CREDENTIALS_V2_SCRYPT_PARAMS).toBeTypeOf("object");
	expect(mod.AuthTokenKdf).toBeTypeOf("object");
	expect(mod.CredentialsVersion).toBeTypeOf("object");
	expect(mod.AUTH_TOKEN_VERSION).toBe(2);
});
