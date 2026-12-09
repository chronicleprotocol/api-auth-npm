import { scryptAsync } from "@noble/hashes/scrypt.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { bytesToHex, concatHex, keccak256, toHex } from "viem";
export function normalizeUsername(username) {
    return username.toLowerCase().normalize("NFC");
}
export function deriveKeyFromCredentials(username, password) {
    const usernameHash = keccak256(toHex(`Chronicle API Auth username: ${normalizeUsername(username)}`));
    const passwordHash = keccak256(toHex(`Chronicle API Auth password: ${password}`));
    return keccak256(concatHex([usernameHash, passwordHash]));
}
export const CREDENTIALS_V2_SCRYPT_PARAMS = Object.freeze({
    N: 2 ** 17,
    r: 8,
    p: 1,
    dkLen: 32,
});
export function credentialsV2Salt(username) {
    return `Chronicle API Auth v2 salt: ${normalizeUsername(username)}`;
}
export async function deriveKeyFromCredentialsV2(username, password) {
    const { N, r, p, dkLen } = CREDENTIALS_V2_SCRYPT_PARAMS;
    const key = await scryptAsync(utf8ToBytes(password), utf8ToBytes(credentialsV2Salt(username)), {
        N,
        r,
        p,
        dkLen,
    });
    return bytesToHex(key);
}
export const CredentialsVersion = {
    V1: "v1",
    V2: "v2",
};
export const AuthTokenErrorCode = {
    MISSING_FIELDS: "MISSING_FIELDS",
    INVALID_CREDENTIALS_VERSION: "INVALID_CREDENTIALS_VERSION",
    INVALID_DURATION: "INVALID_DURATION",
    DURATION_EXCEEDS_MAX: "DURATION_EXCEEDS_MAX",
    TOKEN_FAILED: "TOKEN_FAILED",
};
export class AuthTokenError extends Error {
    constructor(code, message) {
        super(message);
        this.error = true;
        this.name = "AuthTokenError";
        this.code = code;
    }
    toJSON() {
        return { error: this.error, code: this.code, message: this.message };
    }
}
