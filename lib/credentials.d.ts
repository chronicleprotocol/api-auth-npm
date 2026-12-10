import { type Hex } from "viem";
export declare function normalizeUsername(username: string): string;
export declare function deriveKeyFromCredentials(username: string, password: string): Hex;
export declare const CREDENTIALS_V2_SCRYPT_PARAMS: Readonly<{
    N: number;
    r: 8;
    p: 1;
    dkLen: 32;
}>;
export declare function credentialsV2Salt(username: string): string;
export declare function deriveKeyFromCredentialsV2(username: string, password: string): Promise<Hex>;
export declare const CredentialsVersion: {
    readonly V1: "v1";
    readonly V2: "v2";
};
export type CredentialsVersion = (typeof CredentialsVersion)[keyof typeof CredentialsVersion];
export declare const AuthTokenErrorCode: {
    readonly MISSING_FIELDS: "MISSING_FIELDS";
    readonly INVALID_CREDENTIALS_VERSION: "INVALID_CREDENTIALS_VERSION";
    readonly INVALID_DURATION: "INVALID_DURATION";
    readonly DURATION_EXCEEDS_MAX: "DURATION_EXCEEDS_MAX";
    readonly TOKEN_FAILED: "TOKEN_FAILED";
};
export type AuthTokenErrorCode = (typeof AuthTokenErrorCode)[keyof typeof AuthTokenErrorCode];
export declare class AuthTokenError extends Error {
    readonly error: true;
    readonly code: AuthTokenErrorCode;
    constructor(code: AuthTokenErrorCode, message: string);
    toJSON(): {
        error: true;
        code: AuthTokenErrorCode;
        message: string;
    };
}
