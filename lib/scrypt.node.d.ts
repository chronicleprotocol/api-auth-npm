import type { ScryptParams } from "./scrypt.js";
export declare function scrypt(password: Uint8Array, salt: Uint8Array, { N, r, p, dkLen }: ScryptParams): Promise<Uint8Array>;
