export interface ScryptParams {
    N: number;
    r: number;
    p: number;
    dkLen: number;
}
export declare function scrypt(password: Uint8Array, salt: Uint8Array, params: ScryptParams): Promise<Uint8Array>;
