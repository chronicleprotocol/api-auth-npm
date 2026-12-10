export const AuthTokenKdf = {
    PASSWORD_V1: "password-v1",
    PASSWORD_V2: "password-v2",
    PRIVATE_KEY: "privateKey",
};
export const AUTH_TOKEN_KDF_CODES = Object.freeze({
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
};
export const AUTH_TOKEN_SIGNATURE_HEX_LENGTH = 130;
export const AUTH_TOKEN_VERSIONS = Object.freeze({
    1: {
        description: "Chronicle API token",
        maxAge: 30 * 60,
        fieldSizes: AUTH_TOKEN_V1_FIELD_SIZES,
        tokenLength: 258,
    },
    2: {
        description: "Chronicle API token",
        maxAge: 30 * 60,
        fieldSizes: { ...AUTH_TOKEN_V1_FIELD_SIZES, kdf: 1 },
        tokenLength: 260,
    },
});
export const AUTH_TOKEN_VERSION = 2;
export const AUTH_TOKEN_SPEC = AUTH_TOKEN_VERSIONS[AUTH_TOKEN_VERSION];
export var AuthTokenCode;
(function (AuthTokenCode) {
    AuthTokenCode["VALID"] = "VALID";
    AuthTokenCode["EXPIRED"] = "EXPIRED";
    AuthTokenCode["NOT_YET_VALID"] = "NOT_YET_VALID";
    AuthTokenCode["DURATION_EXCEEDS_MAX"] = "DURATION_EXCEEDS_MAX";
    AuthTokenCode["INVALID_SIGNATURE"] = "INVALID_SIGNATURE";
    AuthTokenCode["INVALID_VERSION"] = "INVALID_VERSION";
    AuthTokenCode["MALFORMED_TOKEN"] = "MALFORMED_TOKEN";
    AuthTokenCode["SIGNER_NOT_AUTHORIZED"] = "SIGNER_NOT_AUTHORIZED";
    AuthTokenCode["MISSING_TOKEN"] = "MISSING_TOKEN";
})(AuthTokenCode || (AuthTokenCode = {}));
let baseUrl = null;
try {
    baseUrl = localStorage.getItem("CHRONICLE_BASE_URL");
}
catch {
}
baseUrl =
    baseUrl || process?.env?.CHRONICLE_BASE_URL || "https://chroniclelabs.org";
export const CHRONICLE_BASE_URL = baseUrl;
