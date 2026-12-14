import type { Hex } from "viem";
import {
	AuthTokenKdf,
	LEGACY_PRIVATE_KEY_KDF_CODE,
	PRIVATE_KEY_KDF_CODE,
	type PasswordKdf,
} from "./constants.js";
import {
	deriveKeyFromCredentials,
	deriveKeyFromCredentialsV2,
} from "./credentials.js";

/**
 * The status of a credential version.
 *
 * - `current`: new keys are derived with it. Exactly one version is current.
 * - `deprecated`: still accepted. A server that sees the password moves the
 *   account to the current version, and tells clients that still sign with it.
 * - `retired`: refused. Servers delete its addresses. The library no longer
 *   derives or signs with it, but still decodes its `kdf` byte.
 */
export const CredentialStatus = {
	CURRENT: "current",
	DEPRECATED: "deprecated",
	RETIRED: "retired",
} as const;

export type CredentialStatus =
	(typeof CredentialStatus)[keyof typeof CredentialStatus];

/** One way of turning a username and password into a signing key. */
export interface CredentialVersion {
	/** 1, 2, 3, …: higher is newer. */
	readonly version: number;
	/** What a token signed with this version declares. */
	readonly kdf: PasswordKdf;
	/** The token's `kdf` byte. Equal to `version`. */
	readonly kdfCode: number;
	readonly status: CredentialStatus;
	/** When this version stops working (ISO 8601), once that is decided. */
	readonly sunsetAt?: string;
	/**
	 * The private key for a username and password. Uses the fastest
	 * implementation the runtime has (native on Node).
	 */
	readonly derive: (username: string, password: string) => Promise<Hex>;
}

/**
 * Every credential version, oldest first. This list is the only place that
 * knows the versions: servers and clients read it rather than naming versions,
 * so a new version or a status change ships as a library release.
 */
export const CREDENTIAL_VERSIONS: readonly CredentialVersion[] = Object.freeze(
	[
		{
			version: 1,
			kdf: AuthTokenKdf.PASSWORD_V1,
			kdfCode: 1,
			status: CredentialStatus.DEPRECATED,
			derive: async (username: string, password: string) =>
				deriveKeyFromCredentials(username, password),
		},
		{
			version: 2,
			kdf: AuthTokenKdf.PASSWORD_V2,
			kdfCode: 2,
			status: CredentialStatus.CURRENT,
			derive: deriveKeyFromCredentialsV2,
		},
	].map((entry) => Object.freeze(entry)),
);

/** The entry for `version`, or undefined if there is none. */
export function credentialVersion(
	version: number,
): CredentialVersion | undefined {
	return CREDENTIAL_VERSIONS.find((entry) => entry.version === version);
}

/** The version new keys are derived with. */
export function currentCredentialVersion(): CredentialVersion {
	const current = CREDENTIAL_VERSIONS.filter(
		(entry) => entry.status === CredentialStatus.CURRENT,
	);

	if (current.length !== 1) {
		throw new Error(
			`Exactly one credential version must be current, found ${current.length}`,
		);
	}

	return current[0];
}

/** The versions that are not retired, newest first. */
export function supportedCredentialVersions(): CredentialVersion[] {
	return CREDENTIAL_VERSIONS.filter(
		(entry) => entry.status !== CredentialStatus.RETIRED,
	).sort((a, b) => b.version - a.version);
}

/** The password version a token's `kdf` byte names, or undefined. */
export function credentialVersionByKdfCode(
	code: number,
): CredentialVersion | undefined {
	return CREDENTIAL_VERSIONS.find((entry) => entry.kdfCode === code);
}

/**
 * The private key `version` derives from a username and password. Throws for
 * an unknown or retired version.
 */
export async function deriveKey(
	version: number,
	username: string,
	password: string,
): Promise<Hex> {
	const entry = credentialVersion(version);

	if (!entry) {
		throw new Error(`Unknown credential version: ${version}`);
	}

	if (entry.status === CredentialStatus.RETIRED) {
		throw new Error(`Credential version ${version} is retired`);
	}

	return entry.derive(username, password);
}

/** The `kdf` byte for a declared kdf, or undefined if no version declares it. */
export function kdfCode(kdf: string): number | undefined {
	if (kdf === AuthTokenKdf.PRIVATE_KEY) {
		return PRIVATE_KEY_KDF_CODE;
	}

	return CREDENTIAL_VERSIONS.find((entry) => entry.kdf === kdf)?.kdfCode;
}

/** The kdf a `kdf` byte declares, or undefined for an unknown byte. */
export function kdfFromCode(code: number): AuthTokenKdf | undefined {
	if (code === PRIVATE_KEY_KDF_CODE || code === LEGACY_PRIVATE_KEY_KDF_CODE) {
		return AuthTokenKdf.PRIVATE_KEY;
	}

	return credentialVersionByKdfCode(code)?.kdf;
}

/** Whether a declared kdf names a retired password version. */
export function isRetiredKdf(kdf: string): boolean {
	return (
		CREDENTIAL_VERSIONS.find((entry) => entry.kdf === kdf)?.status ===
		CredentialStatus.RETIRED
	);
}
