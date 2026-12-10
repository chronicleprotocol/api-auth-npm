import { bytesToHex, getAddress, hexToBytes } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { AUTH_TOKEN_KDF_CODES, AUTH_TOKEN_SIGNATURE_HEX_LENGTH, AUTH_TOKEN_SPEC, AUTH_TOKEN_VERSION, AUTH_TOKEN_VERSIONS, AuthTokenCode, AuthTokenKdf, } from "./constants.js";
import { AuthTokenError, AuthTokenErrorCode, CredentialsVersion, deriveKeyFromCredentials, deriveKeyFromCredentialsV2, } from "./credentials.js";
import verifyMessage from "./verifyMessage.js";
import { authTokenBytesToMessage, authTokenFormatForLength, authTokenMessageToBytes, } from "./utils.js";
export { AUTH_TOKEN_VERSION, AuthTokenCode, AuthTokenKdf, } from "./constants.js";
export { AuthTokenError, AuthTokenErrorCode, CREDENTIALS_V2_SCRYPT_PARAMS, credentialsV2Salt, CredentialsVersion, deriveKeyFromCredentials, deriveKeyFromCredentialsV2, normalizeUsername, } from "./credentials.js";
export async function signAuthToken({ privateKey, duration = AUTH_TOKEN_SPEC.maxAge, kdf = AuthTokenKdf.PRIVATE_KEY, }) {
    if (!Object.prototype.hasOwnProperty.call(AUTH_TOKEN_KDF_CODES, kdf)) {
        throw new Error(`Invalid kdf: ${String(kdf)}`);
    }
    if (duration > AUTH_TOKEN_SPEC.maxAge) {
        throw new Error(`Duration exceeds max of ${AUTH_TOKEN_SPEC.maxAge} seconds`);
    }
    const account = privateKeyToAccount(privateKey);
    const validFrom = Math.floor(Date.now() / 1000);
    const validTo = validFrom + duration;
    const nonce = parseInt((Math.random() * 1e16).toString(16).slice(0, 6), 16);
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
    if (credentialsVersion !== CredentialsVersion.V1 &&
        credentialsVersion !== CredentialsVersion.V2) {
        throw new AuthTokenError(AuthTokenErrorCode.INVALID_CREDENTIALS_VERSION, 'credentialsVersion, if provided, must be "v1" or "v2"');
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
        const [privateKey, kdf] = credentialsVersion === CredentialsVersion.V2
            ? [
                await deriveKeyFromCredentialsV2(username, password),
                AuthTokenKdf.PASSWORD_V2,
            ]
            : [
                deriveKeyFromCredentials(username, password),
                AuthTokenKdf.PASSWORD_V1,
            ];
        return await signAuthToken({
            privateKey,
            duration: validatedDuration,
            kdf,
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
