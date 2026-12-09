# Getting Started

## Install the NPM module

```sh
npm install --save @chronicleprotocol/api-auth
```

## Usage

Generating authentication tokens programmatically:

```js
import { signAuthToken } from "@chronicleprotocol/api-auth";

const { token, message } = signAuthToken({
	// private key is 0x prefixed 32 byte hex string
	privateKey: "0xabc...",
});

// `token` is hex string to be included as Authorization header (see below)
// `message` is object containing decoded data within `token`. Optional,
// but can be useful for programmatic token handling
```

Generating authentication tokens from a username/password pair:

```js
import { signAuthTokenFromCredentials } from "@chronicleprotocol/api-auth";

// The private key is derived deterministically from the credentials, so the
// same (username, password, version) always maps to the same signer address.
// Usernames are case-insensitive (lowercased + Unicode NFC normalized);
// passwords are case-sensitive.
const { token, message } = await signAuthTokenFromCredentials({
	username: "myusername",
	password: "mypassword123",
	credentialsVersion: "v1", // "v1" (default in 0.x) or "v2"; see below
	// duration: 1800, // optional, in seconds
});

// Validation failures throw an `AuthTokenError` with a machine-readable
// `code` (see `AuthTokenErrorCode`): MISSING_FIELDS,
// INVALID_CREDENTIALS_VERSION, INVALID_DURATION, DURATION_EXCEEDS_MAX, or
// TOKEN_FAILED.
```

### Credential versions

| Version | Derivation | Status |
| --- | --- | --- |
| `v1` | keccak256 over the username and password | Deprecated: no work factor, so a signer address allows fast offline password guessing |
| `v2` | scrypt (N=2^17, r=8, p=1, 32 bytes) over the password, salted with the normalized username | Use this. One derivation takes about 0.3 s and 128 MiB |

An account is on the version its current password was set with. Keep using
`v1` (the default) until Chronicle announces that password changes at
https://chroniclelabs.org/dashboard/access create `v2` accounts. Until then, a
changed password is still a `v1` password, and `v2` tokens for it are refused.

After that announcement, to move an account from `v1` to `v2`:

1. Upgrade to `@chronicleprotocol/api-auth` 0.4.0 or later, and pass
   `credentialsVersion: "v2"`.
2. Change the password at https://chroniclelabs.org/dashboard/access. From
   that moment only `v2` tokens work for the account, so deploy step 1 at the
   same time.

`v1` credentials stop working on the cutover date that Chronicle announces.

The lower-level helpers `deriveKeyFromCredentials(username, password)` (v1),
`deriveKeyFromCredentialsV2(username, password)` (v2, async) and
`normalizeUsername(username)` are also exported, e.g. for computing the signer
address for a credential pair without signing a token.

### Token format

Tokens from 0.4.0 on are format 2 (260 hex characters). Format 2 adds a signed
`kdf` byte that says how the signing key was made: `password-v1`,
`password-v2` or `privateKey`. `signAuthTokenFromCredentials` sets it.
`signAuthToken` defaults it to `privateKey`; if you sign with a key derived from
a username and password, pass `kdf` yourself. `verifyAuthToken` and
`parseAuthToken` accept format 1 (258 characters, no `kdf`) and format 2.

To generate a token via the command line, use:

```bash
# Please do not put your private key directly in the command and have it show up in your shell history :-(
npx @chronicleprotocol/api-auth --privateKey=$PRIVATE_KEY
```

> NOTE: Your public signing address must be allow-listed on our servers before your tokens will be valid.

Using an auth token to fetch an API endpoint programmatically:

```js
fetch("https://chroniclelabs.org/api/authTest", {
	headers: {
		Authorization: `Bearer ${token}`,
	},
});
```

or via command line:

```bash
curl --header "Authorization: Bearer $AUTH_TOKEN" https://chroniclelabs.org/api/authTest
```
