import { bytesToHex, bytesToNumber, bytesToString, getAddress, numberToBytes, stringToBytes, } from "viem";
import { AUTH_TOKEN_KDF_CODES, AUTH_TOKEN_VERSIONS, } from "./constants.js";
export function ensure0xPrefix(str) {
    return str.startsWith("0x") ? str : ("0x" + str);
}
export function strip0xPrefix(str) {
    return str.replace(/^0x/, "");
}
export function authTokenFormatForLength(length) {
    for (const [version, spec] of Object.entries(AUTH_TOKEN_VERSIONS)) {
        if (spec.tokenLength === length) {
            return Number(version);
        }
    }
    return undefined;
}
export function kdfFromCode(code) {
    for (const [kdf, kdfCode] of Object.entries(AUTH_TOKEN_KDF_CODES)) {
        if (kdfCode === code) {
            return kdf;
        }
    }
    return undefined;
}
export function authTokenMessageToBytes(message, format = 1) {
    const { fieldSizes } = AUTH_TOKEN_VERSIONS[1];
    const bytes = [
        ...stringToBytes(message.description, { size: fieldSizes.description }),
        ...numberToBytes(message.version, { size: fieldSizes.version }),
        ...numberToBytes(message.validFrom, { size: fieldSizes.validFrom }),
        ...numberToBytes(message.validTo, { size: fieldSizes.validTo }),
        ...numberToBytes(BigInt(message.signer), { size: fieldSizes.signer }),
        ...numberToBytes(message.nonce, { size: fieldSizes.nonce }),
    ];
    if (format === 2) {
        if (!message.kdf ||
            !Object.prototype.hasOwnProperty.call(AUTH_TOKEN_KDF_CODES, message.kdf)) {
            throw new Error(`Invalid kdf: ${String(message.kdf)}`);
        }
        bytes.push(...numberToBytes(AUTH_TOKEN_KDF_CODES[message.kdf], {
            size: AUTH_TOKEN_VERSIONS[2].fieldSizes.kdf,
        }));
    }
    return Uint8Array.from(bytes);
}
export function authTokenBytesToMessage(bytes, format = 1) {
    const { fieldSizes } = AUTH_TOKEN_VERSIONS[1];
    let pointer = 0;
    const take = (size) => bytes.slice(pointer, (pointer += size));
    const message = {
        description: bytesToString(take(fieldSizes.description)).replace(/\x00+$/, ""),
        version: bytesToNumber(take(fieldSizes.version)),
        validFrom: bytesToNumber(take(fieldSizes.validFrom)),
        validTo: bytesToNumber(take(fieldSizes.validTo)),
        signer: getAddress(bytesToHex(take(fieldSizes.signer))),
        nonce: bytesToNumber(take(fieldSizes.nonce)),
    };
    if (format === 2) {
        const kdf = kdfFromCode(bytesToNumber(take(AUTH_TOKEN_VERSIONS[2].fieldSizes.kdf)));
        if (kdf) {
            message.kdf = kdf;
        }
    }
    return message;
}
