import { scrypt as nodeScrypt } from "node:crypto";
import type { ScryptParams } from "./scrypt.js";

/**
 * scrypt on Node's native, async `crypto.scrypt`, which runs in the libuv
 * thread pool and keeps the event loop free. Node resolves `#scrypt` here (see
 * the `imports` map in package.json); other runtimes get `scrypt.ts`. Both give
 * the same bytes.
 */
export function scrypt(
	password: Uint8Array,
	salt: Uint8Array,
	{ N, r, p, dkLen }: ScryptParams,
): Promise<Uint8Array> {
	// OpenSSL needs about 128 * r * (N + p + 2) bytes and refuses to start above
	// `maxmem`, whose default (32 MiB) is below what v2 needs. 1 MiB of headroom.
	const maxmem = 128 * r * (N + p + 2) + 1024 * 1024;

	return new Promise((resolve, reject) => {
		nodeScrypt(password, salt, dkLen, { N, r, p, maxmem }, (error, key) =>
			error
				? reject(error)
				: resolve(new Uint8Array(key.buffer, key.byteOffset, key.byteLength)),
		);
	});
}
