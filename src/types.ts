import { Address } from "viem";
import type { AuthTokenKdf } from "./constants.js";

export interface AuthTokenMessage {
	description: string;
	/** Token format: 1 (no `kdf`) or 2. */
	version: number;
	validFrom: number;
	validTo: number;
	signer: Address;
	nonce: number;
	/**
	 * How the signing key was made, as declared by the signer (informational,
	 * see AuthTokenKdf). Present in format 2 tokens; absent in
	 * format 1 tokens and when a format 2 token carries an unknown code (which
	 * `verifyAuthToken` reports as MALFORMED_TOKEN).
	 */
	kdf?: AuthTokenKdf;
}
