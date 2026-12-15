import { scrypt as nodeScrypt } from "node:crypto";
export function scrypt(password, salt, { N, r, p, dkLen }) {
    const maxmem = 128 * r * (N + p + 2) + 1024 * 1024;
    return new Promise((resolve, reject) => {
        nodeScrypt(password, salt, dkLen, { N, r, p, maxmem }, (error, key) => error
            ? reject(error)
            : resolve(new Uint8Array(key.buffer, key.byteOffset, key.byteLength)));
    });
}
