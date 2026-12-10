import { type Hex } from "viem";
import { type AuthTokenKdf, type AuthTokenVersion } from "./constants.js";
import { AuthTokenMessage } from "./types.js";
export declare function ensure0xPrefix(str: Hex | string): Hex;
export declare function strip0xPrefix(str: Hex | string): string;
export declare function authTokenFormatForLength(length: number): AuthTokenVersion | undefined;
export declare function kdfFromCode(code: number): AuthTokenKdf | undefined;
export declare function authTokenMessageToBytes(message: AuthTokenMessage, format?: AuthTokenVersion): Uint8Array<ArrayBuffer>;
export declare function authTokenBytesToMessage(bytes: Uint8Array, format?: AuthTokenVersion): AuthTokenMessage;
