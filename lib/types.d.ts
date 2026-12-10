import { Address } from "viem";
import type { AuthTokenKdf } from "./constants.js";
export interface AuthTokenMessage {
    description: string;
    version: number;
    validFrom: number;
    validTo: number;
    signer: Address;
    nonce: number;
    kdf?: AuthTokenKdf;
}
