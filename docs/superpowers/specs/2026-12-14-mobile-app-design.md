# Parley mobile app: design

Date: 2026-12-14. Status: approved approach (stack, accounts, platforms, order).
Phase 1 (server) is specified in full here; phase 2 (the app) is specified at the
level needed to plan it and gets its own plan before any code is written.

## Intent

Parley gets a native phone app so a phone user can hold an end-to-end encrypted
1:1 conversation with a web user. It must speak exactly the wire protocol in
`docs/PROTOCOL.md`, keep every invariant the web client keeps, and use the chosen
Stamps design with Logo A. It is a portfolio piece, so correctness and a clear
security story matter more than feature count.

## Decisions the user made (2026-12-14)

| Question | Decision |
|---|---|
| Accounts | **Separate phone accounts.** A key never leaves the device that created it, so a web account is not opened on the phone in v1. |
| Platforms | **Android now, iOS later.** Built and tested on this Windows PC's emulator; code stays iOS-ready. |
| Stack | Expo SDK 58 (React Native 0.88.2, React 19.3), react-native-quick-crypto, tweetnacl, @noble/hashes, a native sign-in on the server, Stamps design. |
| Order | **Server change first**, reviewed and merged on its own; then the app. |

## Goals

- Android app with feature parity with the web client: create account, sign in,
  remove this phone's key, conversation list, open a conversation by username,
  send and receive, key pinning, key-change warning and acceptance, safety
  numbers and verification.
- Byte-compatible with the web client: each decrypts the other's messages and
  both show the same safety number for the same pair of keys.
- Server change that lets a non-browser client authenticate without weakening
  the web client's cookie and CSRF protections.

## Non-goals (v1)

iOS builds, push notifications, using one account on several devices, a local
message cache, biometric unlock, the Night mail dark theme, group chat,
screenshot blocking, app-store release.

## Anti-goals (failure even if it works)

- The raw password, the unwrapped secret key, or a session token written to disk.
- The wrapped key leaving the phone (cloud backup, logs, server).
- A wire format that drifts from the web client.
- Any change to the web client's cookie flow or its CSRF defence.

## Constraints

- Hermes has no Web Crypto `subtle`, no IndexedDB and no WebAssembly, so
  libsodium-wrappers and the web storage layer cannot run on the phone.
- The server's Origin middleware rejects every state-changing request without an
  allowed `Origin`; auth is cookie-only by design (`docs/PROTOCOL.md` §auth).
- The database has no migration tool (`Base.metadata.create_all`), so the server
  change must not alter the schema.
- Windows host: Android only. The first native build downloads the Android NDK.
- Repository rule: Claude never commits; every phase ends as an uncommitted change
  the user reviews and commits.

## Approaches considered

### Crypto on the phone

1. **react-native-libsodium** (native libsodium over JSI). Rejected: its iOS build
   fails on React Native 0.88 (upstream issue #110, open), it lacks
   `crypto_scalarmult_base` and `memzero`, and it has had no release since
   February 2026.
2. **libsodium-wrappers under Hermes.** Rejected: needs WebAssembly.
3. **Chosen:** react-native-quick-crypto (native OpenSSL; Web Crypto `subtle` for
   PBKDF2-SHA-256 and AES-256-GCM, plus secure random) + tweetnacl (`nacl.box`,
   the same Curve25519-XSalsa20-Poly1305 construction and byte layout as
   libsodium's `crypto_box_easy`) + @noble/hashes (`blake2b`, matching
   `crypto_generichash` with a 64-byte output). tweetnacl and noble are pure
   JavaScript, so Jest exercises the real implementation, not a mock.

### How the phone authenticates

1. **Cookies plus an explicit `Origin` header from the app.** `docs/PROTOCOL.md`
   already allows non-browser clients to send `Origin`. Rejected: the OS cookie
   store writes the 30-day refresh cookie to disk, and behaviour depends on the
   React Native and Expo networking stacks.
2. **Chosen: native sign-in endpoints that return tokens in the response body**,
   used as `Authorization: Bearer`, held only in memory. The cookie flow is
   untouched.

### Sharing code with the web client

1. **One shared workspace package for web and phone.** Deferred: it restructures
   the reviewed web code and its build and CI; a later cleanup.
2. **Importing the web source into the phone bundle.** Rejected: it would load a
   second copy of React and zustand and pull in browser-only globals.
3. **Chosen:** the phone carries its own adapted copy of the protocol, API and
   engine code, guarded by shared test vectors that the web code generates.

## Phase 1: server (this change)

### Endpoints

All under `/api/v1/auth/native/`. None reads or sets a cookie.

| Method | Path | Body | Success |
|---|---|---|---|
| `POST` | `/register` | same as `/auth/register` | `201` `{user, access_token, refresh_token, token_type, expires_in}` |
| `POST` | `/login` | same as `/auth/login` | `200` same shape |
| `POST` | `/refresh` | `{"refresh_token": "..."}` | `200` `{access_token, refresh_token, token_type, expires_in}` |
| `POST` | `/logout` | optional `{"refresh_token": "..."}`, optional Bearer header | `200` `{"status": "ok"}`, idempotent |

- `token_type` is `"bearer"`; `expires_in` is the access lifetime in seconds.
- Register and login share the web endpoints' rate-limit buckets, so switching
  endpoints does not double an attacker's attempts.
- Refresh uses the same session table and the same rules as the cookie refresh:
  single-use rotation, the reuse grace window, and revoke-everything on reuse
  outside the window. A rejected refresh is a uniform `401`.
- Logout revokes the session named by a valid Bearer access token and the
  session named by a valid refresh token; invalid or missing credentials still
  return `200`.

### Tokens

- The access token is the existing HS256 JWT with a distinct `typ`:
  `"native_access"` instead of `"access"`. The Bearer path accepts only
  `native_access`; the cookie path accepts only `access`. A token minted for one
  transport is rejected on the other.
- Refresh tokens are the existing 32-byte random tokens, stored as SHA-256. No
  schema change: native and cookie sessions share the `sessions` table.

### Authenticated endpoints

`get_auth_context` accepts either credential, never both:

- If any `Authorization` header is present, the request is authenticated by it
  alone and cookies are ignored. It must be exactly one header of the form
  `Bearer <token>` (scheme case-insensitive, RFC 6750 token characters);
  anything else is `401` with `WWW-Authenticate: Bearer`.
- Otherwise the `parley_access` cookie is used, exactly as today.

### Origin rule for state-changing requests

- An `Origin` header, when present, must still match the allowlist exactly.
- A request **without** `Origin` is allowed only if it carries a well-formed
  Bearer `Authorization` header or targets one of the four native auth paths
  (exact path match). Everything else without `Origin` stays `403`.

Why this keeps the CSRF defence: the check exists so another website cannot spend
a browser's ambient cookies. Browsers send `Origin` on cross-site state-changing
requests, so those still hit the allowlist. A browser cannot attach an
`Authorization: Bearer` header cross-site: CORS does not allow that header, so
the preflight fails. A Bearer request is never authenticated by cookies. The
native auth endpoints neither read nor set cookies, so a forged call to them
cannot use or plant a browser session.

> **Implementation note (2026-12-14).** The built rule is stricter than the two
> bullets above in two ways. A Bearer request without `Origin` is also refused
> when its path starts with `/api/v1/auth`, because the cookie register, login,
> refresh and logout routes read cookies directly and do not go through
> `get_auth_context`. Paths are compared as the router matches them, without
> any `root_path`. `docs/PROTOCOL.md` section 5.3 has the rule as built.

### Tests (new `backend/tests/test_native_auth.py`, plus existing suites)

Register, login, refresh and logout happy paths; no `Set-Cookie` on any native
response; `Cache-Control: no-store`; shared rate limits; Bearer access to
`/users/{u}/key`, `/messages`, inbox, sent and ack without `Origin`; cookie
token rejected as Bearer and native token rejected as cookie; malformed, duplicate
and non-Bearer `Authorization` headers; a Bearer request with a valid cookie but a
bad token is `401`; a Basic header does not bypass the Origin check; a Bearer
request with a disallowed `Origin` is `403`; refresh rotation, grace-window
replay and reuse detection; expired and revoked sessions; CORS preflight refuses
`Authorization`. Every existing test keeps passing unchanged in meaning;
`test_authorization_header_is_not_accepted` keeps passing because a cookie token
is not a native token.

> **Implementation note (2026-12-14).** One existing test changed its requests.
> `test_secrets_bodies_and_auth_headers_are_not_logged` sent cookies together
> with a junk Bearer header, which is now `401` by design. It now sends a
> cookie request, a native request and a bad-Bearer request separately, and
> still checks that none of their secrets reach the logs.

### Docs

`docs/PROTOCOL.md` (auth section, endpoint table, the Origin rule),
`docs/THREAT_MODEL.md` (native client), `docs/SECURITY_FINDINGS.md` (a later-change
note under the Origin section), `README.md` where it describes auth,
`CHANGELOG.md`.

## Phase 2: the app (planned after phase 1 merges)

### Shape

`mobile/` is a standalone Expo project (own `package.json` and lockfile), like
`frontend/`. Dependencies are installed with `npx expo install` so versions
match Expo SDK 58 (React Native 0.88.2, not npm's latest). It runs as a
development build (`npx expo run:android`); Expo Go cannot load the native
crypto module.

```
mobile/
  app.json            Expo config: name, package id, allowBackup false, icons
  src/app/            screens (Expo Router): sign in, create account,
                      conversations, conversation, safety number
  src/crypto/         ported protocol code + platform primitives
  src/storage/        secure store (wrapped key), SQLite (contact pins, prefs)
  src/api/            Bearer client with single-flight refresh; message API
  src/session/        in-memory vault and session store
  src/messaging/      ported engine and store (AppState instead of visibility)
  src/ui/             Stamps theme, stamp, airmail stripe, message card
```

### Crypto

Ported from `frontend/src/crypto` with one platform module underneath:

- `nacl.box` / `nacl.box.open` for `crypto_box_easy` / `crypto_box_open_easy`;
  `nacl.box.keyPair.fromSecretKey` for the public key check
  (`crypto_scalarmult_base`); secret keys come from quick-crypto's random bytes.
- `blake2b(input, { dkLen: 64 })` for the safety number.
- quick-crypto `subtle` for PBKDF2 (600,000 iterations) and AES-GCM, with the same
  salts, AAD and blob format as the web client.
- Password normalisation (`NFKC`), base64 rules and envelope checks unchanged.

### Proof of compatibility

`test-vectors/` (repository root) holds vectors generated by the web crypto code:
auth secrets (including non-ASCII passwords), a wrapped-key blob, box messages in
both directions, safety numbers, and envelope-mismatch cases. The web test suite
checks the file against its own code; the phone's Jest suite checks the phone
code against it and also round-trips with libsodium-wrappers as a reference; a
development-only check runs the vectors on the emulator, because Jest mocks the
native module. PBKDF2 time is measured on the emulator.

### Storage and session

- Wrapped key: expo-secure-store (Android Keystore; iOS
  `WHEN_UNLOCKED_THIS_DEVICE_ONLY`).
- Contact pins and the last username: expo-sqlite.
- `android.allowBackup` is `false`, so app data never reaches a cloud backup.
- Access and refresh tokens and the unwrapped secret key live only in memory.
  Each app start asks for the password, as a browser reload does today.
- Messages stay memory-only and are re-fetched and decrypted on sign-in.

### Networking

API base URL from `EXPO_PUBLIC_API_URL`; the emulator default is
`http://10.0.2.2:8000`. Plain HTTP is allowed in debug builds only.

### Look

Stamps: ink `#16233F`, airmail blue `#1F4E99`, red `#A81F27`, paper `#DDE3E0`,
rule `#B5C0BC`, muted text `#465266`; Young Serif for names and titles,
Instrument Sans for text, a monospace face for safety-number digits. Contacts are
stamps with their initial; a verified contact's stamp carries a postmark. The
app icon and splash use Logo A.

### Quality

Jest with jest-expo and React Native Testing Library: crypto vectors, the ported
engine tests, storage, API client and the main screens. A `mobile` CI job runs
typecheck, tests and an Android bundle export; Dependabot gets a `/mobile` entry.

## Left to the builder (calls made here, for the user to check)

- Native endpoint paths under `/api/v1/auth/native/` and the `native_access` token type.
- Sessions shared between web and phone rather than a new column (no migrations).
- Phone package id and display name to confirm before any store release.
- Expo Router for navigation.
- Whether the phone locks itself after time in the background (proposed for phase 2:
  lock after 5 minutes in the background).
