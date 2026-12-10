import { Hex } from "viem";
import { AuthTokenCode, AuthTokenKdf } from "./constants.js";
import { CredentialsVersion } from "./credentials.js";
import type { AuthTokenMessage } from "./types.js";
export { AUTH_TOKEN_VERSION, AuthTokenCode, AuthTokenKdf, type AuthTokenVersion, } from "./constants.js";
export { AuthTokenError, AuthTokenErrorCode, CREDENTIALS_V2_SCRYPT_PARAMS, credentialsV2Salt, CredentialsVersion, deriveKeyFromCredentials, deriveKeyFromCredentialsV2, normalizeUsername, } from "./credentials.js";
export type { AuthTokenMessage } from "./types.js";
export declare function signAuthToken({ privateKey, duration, kdf, }: {
    privateKey: Hex;
    duration?: number;
    kdf?: AuthTokenKdf;
}): Promise<{
    token: string;
    message: AuthTokenMessage;
}>;
export declare function signAuthTokenFromCredentials({ username, password, duration, credentialsVersion, }: {
    username: string;
    password: string;
    duration?: number;
    credentialsVersion?: CredentialsVersion;
}): Promise<{
    token: string;
    message: AuthTokenMessage;
}>;
export declare function verifyAuthToken(authToken: string): {
    isValid: boolean;
    code: AuthTokenCode;
};
export declare function parseAuthToken(authToken: string): AuthTokenMessage;
