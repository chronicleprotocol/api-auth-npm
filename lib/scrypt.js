import { scryptAsync } from "@noble/hashes/scrypt.js";
export function scrypt(password, salt, params) {
    return scryptAsync(password, salt, params);
}
