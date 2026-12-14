import { scryptAsync } from "@noble/hashes/scrypt.js";

/** The scrypt parameters a credential version fixes. */
export interface ScryptParams {
	N: number;
	r: number;
	p: number;
	dkLen: number;
}

/**
 * scrypt in JavaScript (`@noble/hashes`), for browsers and any runtime without
 * `node:crypto`. It gives the event loop back while it runs, so a page keeps
 * painting. Node resolves `#scrypt` to `scrypt.node.ts` instead (see the
 * `imports` map in package.json); both give the same bytes.
 */
export function scrypt(
	password: Uint8Array,
	salt: Uint8Array,
	params: ScryptParams,
): Promise<Uint8Array> {
	return scryptAsync(password, salt, params);
}
