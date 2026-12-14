import { AuthTokenKdf, LEGACY_PRIVATE_KEY_KDF_CODE, PRIVATE_KEY_KDF_CODE, } from "./constants.js";
import { deriveKeyFromCredentials, deriveKeyFromCredentialsV2, } from "./credentials.js";
export const CredentialStatus = {
    CURRENT: "current",
    DEPRECATED: "deprecated",
    RETIRED: "retired",
};
export const CREDENTIAL_VERSIONS = Object.freeze([
    {
        version: 1,
        kdf: AuthTokenKdf.PASSWORD_V1,
        kdfCode: 1,
        status: CredentialStatus.DEPRECATED,
        derive: async (username, password) => deriveKeyFromCredentials(username, password),
    },
    {
        version: 2,
        kdf: AuthTokenKdf.PASSWORD_V2,
        kdfCode: 2,
        status: CredentialStatus.CURRENT,
        derive: deriveKeyFromCredentialsV2,
    },
].map((entry) => Object.freeze(entry)));
export function credentialVersion(version) {
    return CREDENTIAL_VERSIONS.find((entry) => entry.version === version);
}
export function currentCredentialVersion() {
    const current = CREDENTIAL_VERSIONS.filter((entry) => entry.status === CredentialStatus.CURRENT);
    if (current.length !== 1) {
        throw new Error(`Exactly one credential version must be current, found ${current.length}`);
    }
    return current[0];
}
export function supportedCredentialVersions() {
    return CREDENTIAL_VERSIONS.filter((entry) => entry.status !== CredentialStatus.RETIRED).sort((a, b) => b.version - a.version);
}
export function credentialVersionByKdfCode(code) {
    return CREDENTIAL_VERSIONS.find((entry) => entry.kdfCode === code);
}
export async function deriveKey(version, username, password) {
    const entry = credentialVersion(version);
    if (!entry) {
        throw new Error(`Unknown credential version: ${version}`);
    }
    if (entry.status === CredentialStatus.RETIRED) {
        throw new Error(`Credential version ${version} is retired`);
    }
    return entry.derive(username, password);
}
export function kdfCode(kdf) {
    if (kdf === AuthTokenKdf.PRIVATE_KEY) {
        return PRIVATE_KEY_KDF_CODE;
    }
    return CREDENTIAL_VERSIONS.find((entry) => entry.kdf === kdf)?.kdfCode;
}
export function kdfFromCode(code) {
    if (code === PRIVATE_KEY_KDF_CODE || code === LEGACY_PRIVATE_KEY_KDF_CODE) {
        return AuthTokenKdf.PRIVATE_KEY;
    }
    return credentialVersionByKdfCode(code)?.kdf;
}
export function isRetiredKdf(kdf) {
    return (CREDENTIAL_VERSIONS.find((entry) => entry.kdf === kdf)?.status ===
        CredentialStatus.RETIRED);
}
