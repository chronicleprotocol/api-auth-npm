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
	credentialsVersion: "v1", // "v<n>" for a version that is not retired; "v1" is the default in 0.x. See below
	// duration: 1800, // optional, in seconds
});

// Validation failures throw an `AuthTokenError` with a machine-readable
// `code` (see `AuthTokenErrorCode`): MISSING_FIELDS,
// INVALID_CREDENTIALS_VERSION, INVALID_DURATION, DURATION_EXCEEDS_MAX, or
// TOKEN_FAILED.
```

### Credential versions

`CREDENTIAL_VERSIONS` lists every way of turning a username and password into a
key, oldest first. Each entry has a `version` number, the `kdf` a token signed
with it declares, a `status`, an optional `sunsetAt` date and a `derive`
function. Servers and clients read this list instead of naming versions, so a
new version or a status change ships as a library release.

| Version | Derivation                                                                                 | Status in 0.5.0                                                                         |
| ------- | ------------------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------- |
| `v1`    | keccak256 over the username and password                                                   | `deprecated`: no work factor, so a signer address allows fast offline password guessing |
| `v2`    | scrypt (N=2^17, r=8, p=1, 32 bytes) over the password, salted with the normalized username | `current`. One derivation takes about 0.3 s and 128 MiB                                 |

- `current`: new keys are derived with it. Exactly one version is current.
- `deprecated`: still accepted. A server that sees the password moves the
  account to the current version.
- `retired`: refused. The library no longer derives or signs with it.

Helpers: `currentCredentialVersion()`, `supportedCredentialVersions()` (newest
first, not retired), `credentialVersion(n)`, `deriveKey(n, username, password)`.

On Node, v2 runs on the native `crypto.scrypt` in the thread pool; in browsers
it runs on `@noble/hashes`. Both give the same bytes. A server that derives
from untrusted requests must rate-limit first and cap how many derivations run
at once: each holds 128 MiB until it finishes.

An account can hold an address for more than one version. Chronicle's server
adds the current version's address whenever it checks the account's password,
for example at `POST /api/v1/auth/token`, so callers of that route move
forward without any change. If you sign locally with
`signAuthTokenFromCredentials`, keep the default `v1` until your account has a
`v2` address, then switch to `credentialsVersion: "v2"`.

The lower-level helpers `deriveKeyFromCredentials(username, password)` (v1),
`deriveKeyFromCredentialsV2(username, password)` (v2, async) and
`normalizeUsername(username)` are also exported, e.g. for computing the signer
address for a credential pair without signing a token.

### Token format

Tokens from 0.4.0 on are format 2 (260 hex characters). Format 2 adds a signed
`kdf` byte that says how the signing key was made: `0` for `privateKey`, and
`n` for password version n (`1` = `password-v1`, `2` = `password-v2`). The
byte is the signer's own claim, so a server must decide access from the
account's stored address, not from this byte. `signAuthTokenFromCredentials`
sets it. `signAuthToken` defaults it to `privateKey`; if you sign with a key
derived from a username and password, pass `kdf` yourself.

api-auth 0.4.0 wrote `3` for `privateKey`. 0.5.0 writes `0` and still reads `3`
as `privateKey`, so tokens from 0.4.0 keep working; that alias is removed
before any version uses byte 3. The reverse does not hold: a 0.4.0 verifier
refuses byte `0` as `MALFORMED_TOKEN`. **Upgrade every verifier to 0.5.0
before any client signs with 0.5.0.** `verifyAuthToken` and `parseAuthToken` accept
format 1 (258 characters, no `kdf`) and format 2. The nonce is 3 bytes from
`crypto.getRandomValues`.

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
