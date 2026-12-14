import type { Hex } from "viem";
import { AuthTokenKdf, type PasswordKdf } from "./constants.js";
export declare const CredentialStatus: {
    readonly CURRENT: "current";
    readonly DEPRECATED: "deprecated";
    readonly RETIRED: "retired";
};
export type CredentialStatus = (typeof CredentialStatus)[keyof typeof CredentialStatus];
export interface CredentialVersion {
    readonly version: number;
    readonly kdf: PasswordKdf;
    readonly kdfCode: number;
    readonly status: CredentialStatus;
    readonly sunsetAt?: string;
    readonly derive: (username: string, password: string) => Promise<Hex>;
}
export declare const CREDENTIAL_VERSIONS: readonly CredentialVersion[];
export declare function credentialVersion(version: number): CredentialVersion | undefined;
export declare function currentCredentialVersion(): CredentialVersion;
export declare function supportedCredentialVersions(): CredentialVersion[];
export declare function credentialVersionByKdfCode(code: number): CredentialVersion | undefined;
export declare function deriveKey(version: number, username: string, password: string): Promise<Hex>;
export declare function kdfCode(kdf: string): number | undefined;
export declare function kdfFromCode(code: number): AuthTokenKdf | undefined;
export declare function isRetiredKdf(kdf: string): boolean;
