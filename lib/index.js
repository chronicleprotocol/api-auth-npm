import { bytesToHex, getAddress, hexToBytes } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { AUTH_TOKEN_SIGNATURE_HEX_LENGTH, AUTH_TOKEN_SPEC, AUTH_TOKEN_VERSION, AUTH_TOKEN_VERSIONS, AuthTokenCode, AuthTokenKdf, } from "./constants.js";
import { AuthTokenError, AuthTokenErrorCode, CredentialsVersion, } from "./credentials.js";
import { CredentialStatus, credentialVersion, isRetiredKdf, kdfCode, supportedCredentialVersions, } from "./registry.js";
import verifyMessage from "./verifyMessage.js";
import { authTokenBytesToMessage, authTokenFormatForLength, authTokenMessageToBytes, } from "./utils.js";
export { AUTH_TOKEN_VERSION, AuthTokenCode, AuthTokenKdf, } from "./constants.js";
export { AuthTokenError, AuthTokenErrorCode, CREDENTIALS_V2_SCRYPT_PARAMS, credentialsV2Salt, CredentialsVersion, deriveKeyFromCredentials, deriveKeyFromCredentialsV2, normalizeUsername, } from "./credentials.js";
export { CREDENTIAL_VERSIONS, CredentialStatus, credentialVersion, credentialVersionByKdfCode, currentCredentialVersion, deriveKey, kdfCode, kdfFromCode, supportedCredentialVersions, } from "./registry.js";
function randomNonce() {
    const [a, b, c] = globalThis.crypto.getRandomValues(new Uint8Array(3));
    return (a << 16) | (b << 8) | c;
}
function supportedVersionNames() {
    return supportedCredentialVersions()
        .map(({ version }) => `"v${version}"`)
        .reverse()
        .join(", ");
}
function parseCredentialsVersion(value) {
    if (typeof value !== "string")
        return undefined;
    const match = /^v([1-9][0-9]*)$/.exec(value);
    return match ? Number(match[1]) : undefined;
}
export async function signAuthToken({ privateKey, duration = AUTH_TOKEN_SPEC.maxAge, kdf = AuthTokenKdf.PRIVATE_KEY, }) {
    if (kdfCode(kdf) === undefined) {
        throw new Error(`Invalid kdf: ${String(kdf)}`);
    }
    if (isRetiredKdf(kdf)) {
        throw new Error(`Credential version ${kdf} is retired`);
    }
    if (duration > AUTH_TOKEN_SPEC.maxAge) {
        throw new Error(`Duration exceeds max of ${AUTH_TOKEN_SPEC.maxAge} seconds`);
    }
    const account = privateKeyToAccount(privateKey);
    const validFrom = Math.floor(Date.now() / 1000);
    const validTo = validFrom + duration;
    const nonce = randomNonce();
    const message = {
        description: AUTH_TOKEN_SPEC.description,
        version: AUTH_TOKEN_VERSION,
        validFrom,
        validTo,
        signer: getAddress(account.address),
        nonce,
        kdf,
    };
    const rawMessage = authTokenMessageToBytes(message, AUTH_TOKEN_VERSION);
    const signature = await account.signMessage({
        message: { raw: rawMessage },
    });
    const signatureAndMessage = signature.replace(/^0x/, "") + bytesToHex(rawMessage).replace(/^0x/, "");
    return { token: signatureAndMessage, message };
}
export async function signAuthTokenFromCredentials({ username, password, duration, credentialsVersion = CredentialsVersion.V1, }) {
    if (typeof username !== "string" ||
        typeof password !== "string" ||
        !username ||
        !password) {
        throw new AuthTokenError(AuthTokenErrorCode.MISSING_FIELDS, "Username and password are required");
    }
    const version = credentialVersion(parseCredentialsVersion(credentialsVersion) ?? 0);
    if (!version || version.status === CredentialStatus.RETIRED) {
        const supported = supportedVersionNames();
        throw new AuthTokenError(AuthTokenErrorCode.INVALID_CREDENTIALS_VERSION, `credentialsVersion, if provided, must be one of ${supported}`);
    }
    let validatedDuration;
    if (typeof duration !== "undefined") {
        if (typeof duration !== "number" ||
            !Number.isInteger(duration) ||
            duration <= 0) {
            throw new AuthTokenError(AuthTokenErrorCode.INVALID_DURATION, "Duration, if provided, must be a positive integer number of seconds");
        }
        if (duration > AUTH_TOKEN_SPEC.maxAge) {
            throw new AuthTokenError(AuthTokenErrorCode.DURATION_EXCEEDS_MAX, `Duration exceeds max of ${AUTH_TOKEN_SPEC.maxAge} seconds`);
        }
        validatedDuration = duration;
    }
    try {
        const privateKey = await version.derive(username, password);
        return await signAuthToken({
            privateKey,
            duration: validatedDuration,
            kdf: version.kdf,
        });
    }
    catch (err) {
        const message = err instanceof Error ? err.message : "Failed to generate auth token";
        const code = message.startsWith("Duration exceeds max")
            ? AuthTokenErrorCode.DURATION_EXCEEDS_MAX
            : AuthTokenErrorCode.TOKEN_FAILED;
        throw new AuthTokenError(code, message);
    }
}
export function verifyAuthToken(authToken) {
    const signature = ("0x" +
        authToken.slice(0, AUTH_TOKEN_SIGNATURE_HEX_LENGTH));
    const rawMessage = ("0x" +
        authToken.slice(AUTH_TOKEN_SIGNATURE_HEX_LENGTH));
    const message = parseAuthToken(authToken);
    const format = authTokenFormatForLength(authToken.length);
    const spec = format ? AUTH_TOKEN_VERSIONS[format] : undefined;
    const epochNow = Math.floor(Date.now() / 1000);
    let code = AuthTokenCode.VALID;
    const isValidSignature = verifyMessage({
        address: message.signer,
        message: {
            raw: rawMessage,
        },
        signature,
    });
    if (!isValidSignature) {
        code = AuthTokenCode.INVALID_SIGNATURE;
    }
    else if (!spec || message.version !== format) {
        code = AuthTokenCode.INVALID_VERSION;
    }
    else if (!(message.description === spec.description &&
        message.validFrom < message.validTo &&
        message.nonce >= 0 &&
        message.nonce <= 0xffffff &&
        (format === 1 || message.kdf !== undefined))) {
        code = AuthTokenCode.MALFORMED_TOKEN;
    }
    else if (!(epochNow >= message.validFrom)) {
        code = AuthTokenCode.NOT_YET_VALID;
    }
    else if (!(epochNow <= message.validTo)) {
        code = AuthTokenCode.EXPIRED;
    }
    else if (!(message.validTo - message.validFrom <= spec.maxAge)) {
        code = AuthTokenCode.DURATION_EXCEEDS_MAX;
    }
    return { isValid: code === AuthTokenCode.VALID, code };
}
export function parseAuthToken(authToken) {
    const format = typeof authToken === "string"
        ? authTokenFormatForLength(authToken.length)
        : undefined;
    if (!authToken || !format || !/^[0-9a-f]+$/i.test(authToken)) {
        const lengths = Object.values(AUTH_TOKEN_VERSIONS)
            .map(({ tokenLength }) => tokenLength)
            .join(" or ");
        throw new Error(`Invalid auth token, must be ${lengths} character hex string without 0x prefix`);
    }
    return authTokenBytesToMessage(hexToBytes(("0x" + authToken.slice(AUTH_TOKEN_SIGNATURE_HEX_LENGTH))), format);
}
