export declare const AuthTokenKdf: {
    readonly PASSWORD_V1: "password-v1";
    readonly PASSWORD_V2: "password-v2";
    readonly PRIVATE_KEY: "privateKey";
};
export type PasswordKdf = `password-v${number}`;
export type AuthTokenKdf = typeof AuthTokenKdf.PRIVATE_KEY | PasswordKdf;
export declare const PRIVATE_KEY_KDF_CODE = 0;
export declare const LEGACY_PRIVATE_KEY_KDF_CODE = 3;
export declare const AUTH_TOKEN_SIGNATURE_HEX_LENGTH = 130;
export declare const AUTH_TOKEN_VERSIONS: Readonly<{
    readonly 1: {
        readonly description: "Chronicle API token";
        readonly maxAge: number;
        readonly fieldSizes: {
            readonly description: 32;
            readonly version: 1;
            readonly validFrom: 4;
            readonly validTo: 4;
            readonly signer: 20;
            readonly nonce: 3;
        };
        readonly tokenLength: 258;
    };
    readonly 2: {
        readonly description: "Chronicle API token";
        readonly maxAge: number;
        readonly fieldSizes: {
            readonly kdf: 1;
            readonly description: 32;
            readonly version: 1;
            readonly validFrom: 4;
            readonly validTo: 4;
            readonly signer: 20;
            readonly nonce: 3;
        };
        readonly tokenLength: 260;
    };
}>;
export type AuthTokenVersion = keyof typeof AUTH_TOKEN_VERSIONS;
export declare const AUTH_TOKEN_VERSION = 2;
export declare const AUTH_TOKEN_SPEC: {
    readonly description: "Chronicle API token";
    readonly maxAge: number;
    readonly fieldSizes: {
        readonly kdf: 1;
        readonly description: 32;
        readonly version: 1;
        readonly validFrom: 4;
        readonly validTo: 4;
        readonly signer: 20;
        readonly nonce: 3;
    };
    readonly tokenLength: 260;
};
export declare enum AuthTokenCode {
    VALID = "VALID",
    EXPIRED = "EXPIRED",
    NOT_YET_VALID = "NOT_YET_VALID",
    DURATION_EXCEEDS_MAX = "DURATION_EXCEEDS_MAX",
    INVALID_SIGNATURE = "INVALID_SIGNATURE",
    INVALID_VERSION = "INVALID_VERSION",
    MALFORMED_TOKEN = "MALFORMED_TOKEN",
    SIGNER_NOT_AUTHORIZED = "SIGNER_NOT_AUTHORIZED",
    MISSING_TOKEN = "MISSING_TOKEN"
}
export declare const CHRONICLE_BASE_URL: string;
