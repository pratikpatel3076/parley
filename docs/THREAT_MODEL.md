# Parley Threat Model

Status: design document for the protocol in [PROTOCOL.md](PROTOCOL.md). The
backend MVP implements the server side. The frontend implements the client
crypto layer (`frontend/src/crypto/`), the register, login, and logout screens,
and the 1:1 messaging engine and chat UI (`frontend/src/messaging/`,
`frontend/src/components/chat/`), so account creation, sign-in, sending,
polling, decryption, and key-change acknowledgement work end to end. This model
describes the design and its limits; it is not a claim that the code has been
audited.

## 1. Scope

Parley is a 1:1 end-to-end encrypted messenger. A user registers a username,
generates a libsodium box keypair on the device, and keeps the private key
wrapped in IndexedDB. Messages are encrypted on the sender's device and stored
by the server as opaque nonce + ciphertext. The server relays ciphertext and
stores account metadata.

The security goal is narrow:

- The server cannot read message plaintext from what it stores.
- The server does not receive the private key, the password, or `wrapKey`.
- A message cannot be forged or modified without detection by the recipient.
- A contact's public key change is visible and blocks sending until the user
  acknowledges it.

Everything else is explicitly out of scope or a known limitation.

## 2. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Message plaintext | Sender/recipient device memory; never the server | The content users expect to keep private |
| Private box key (`secretKey`) | Wrapped in IndexedDB; unwrapped in memory while the vault is open | Decrypts every message to/from the identity; compromise breaks all history for that identity |
| Password | User's memory/password manager; typed into the client | Derives `wrapKey`; never sent to the server in the intended design |
| `wrapKey` | Derived in client memory; never persisted | Unlocks the wrapped private key |
| `authSecret` | Derived in client memory; bcrypt hash on the server | Authenticates the user; not sufficient to decrypt messages |
| Public keys | Server and clients | Identity for encryption; substitution enables MITM |
| Contact pins / safety numbers | Client IndexedDB / user's eyes | Detect key substitution after first contact |
| Message ciphertext + nonces | Server and recipient device | Confidential only while keys are safe |
| Contact graph | Server (sender/recipient ids) | Metadata; reveals who talks to whom |
| Session tokens | Browser cookie jar, or a native client's memory (section 3.9); refresh-token hashes in server DB | Account access |
| Server `SECRET_KEY` | Server environment/secret store | Signs sessions; compromise allows session forgery, not message decryption |

## 3. Adversaries

### 3.1 Passive network observer

- **Capabilities:** observes packets, TLS handshake metadata, IP addresses,
  packet sizes, and timing.
- **Can learn:** that a client talks to the Parley server, when, how often, and
  roughly how much data is exchanged. Without breaking TLS, no HTTP bodies,
  cookies, or tokens.
- **Cannot:** read message plaintext or ciphertext contents, recover keys, or
  forge messages.
- **Mitigation:** HTTPS/TLS is required in production. TLS is not pinned; a
  compromised certificate authority or a user who ignores certificate warnings
  can enable an active attack.
- **Residual:** traffic analysis is not prevented. Polling intervals and message
  sizes leak activity and approximate message length.

### 3.2 Honest-but-curious server

- **Capabilities:** runs the documented code, stores the database, serves the
  client, and can inspect everything it receives and stores.
- **Can see:** usernames (from which the public `authSecret` salt is derived),
  public keys, bcrypt hashes of `authSecret`, sender/recipient ids, timestamps,
  ciphertext sizes, nonces, ciphertext, IP addresses, user agents, session
  metadata, polling patterns, and error/rate-limit events.
- **Cannot see:** message plaintext, private keys, `wrapKey`, the raw password,
  or the preimage of `authSecret`. It cannot decrypt a stored message with its
  database alone.
- **Can still do:** withhold, delay, reorder, duplicate, or drop ciphertext;
  deny service; retain data after deletion requests; attempt offline guessing of
  `authSecret` from the bcrypt hash using the public username-derived salt.
  Because it does not hold a wrapped private key, guessing `authSecret` alone
  does not decrypt messages.
- **Important boundary:** the server also serves the JavaScript. An
  honest-but-curious server that is later compromised, or a server operator who
  changes the served code, becomes the malicious-server case. End-to-end
  encryption cannot protect a user from a client that has been rewritten to
  exfiltrate keys.

### 3.3 Malicious server

- **Capabilities:** everything the honest-but-curious server can do, plus
  serving modified JavaScript, lying about public keys, replaying or modifying
  API responses, dropping, delaying, duplicating, or reordering whole
  ciphertexts, and selectively censoring.
- **Can:** steal plaintext or private keys by serving malicious client code;
  substitute a public key on first contact (first-contact MITM); suppress a key
  change warning by lying; replay old ciphertext; drop a message; delay or
  reorder delivery; cause denials of service.
- **Cannot:** forge a valid `crypto_box_easy` ciphertext for a pinned key without
  the sender's private key; decrypt ciphertext without obtaining keys; move a
  ciphertext to a different `client_message_id` without detection; attribute a
  message to a different sender or recipient. Because the authenticated envelope
  names both public keys, a reflected ciphertext (Bob's own message presented as
  Alice's) or a redirect to a third user fails `EnvelopeMismatchError` or
  `DecryptionError`.
- **Mitigations:**
  - Public keys are pinned on first contact; a changed key blocks sending.
  - Safety numbers can be compared out of band to detect substitution.
  - AEAD rejects modified ciphertext.
  - The encrypted v1 envelope carries the `client_message_id` as an
    authenticated `id`, plus the sender and recipient public keys. After
    decryption the client requires the inner `id` to match the outer row id and
    the decoded `from` / `to` bytes to match the expected sender and the
    receiver's own key. This detects a server that swaps ciphertexts between
    rows, reflects a message back to its sender, or redirects it to another
    user (`EnvelopeMismatchError`).
  - Clients should require explicit user acknowledgement before accepting a new
    key.
  - Inbox rows are acknowledged only after they decrypt and are stored. Error
    rows (decryption failure, envelope mismatch, invalid input) and rows from a
    blocked peer are never acknowledged, so a later re-sync can process them
    after the user accepts a changed key.
- **Can still do:** drop, delay, duplicate, or reorder whole ciphertexts; replay
  an old ciphertext in the same conversation; cause denials of service. The
  client deduplicates by direction and `client_message_id`, so a replay that
  keeps its original id is suppressed only if that row is already displayed;
  an old row not seen before can still appear as a valid old message.
- **Hard limit:** if the server serves modified JavaScript, all client-side
  guarantees are void. There is no reproducible-build, code-signing, or
  transparency-log verification in this design. This is not a defense against a
  malicious server; it is a boundary of the threat model.

### 3.4 Stolen device

- **Locked device / offline disk image:** attacker gets IndexedDB, which
  contains the wrapped private key and contact pins. It does not contain a
  message cache. The private key requires the password-derived `wrapKey`. A weak
  password can be guessed offline.
- **Unlocked device or active session:** the unwrapped private key and decrypted
  messages are in process memory. The attacker can read them, screenshot them,
  or use the open session.
- **Mitigations:** OS/browser lock screen, full-disk encryption, a strong unique
  password, and closing the vault on logout. JavaScript cannot guarantee
  zeroization; `sodium.memzero` is best effort because the garbage collector and
  copies may retain bytes.
- **Not provided:** secure enclave storage, hardware-backed key wrapping,
  remote wipe, auto-lock timer, or protection from malware/browser extensions.

### 3.5 Another user

- **Capabilities:** can register, send messages, enumerate some account
  information, spam, and attempt to substitute keys.
- **Can see:** their own conversation, their own recipient's public key, and any
  metadata the server exposes to them (for example, whether a username exists,
  depending on endpoint behavior).
- **Cannot:** decrypt another user's messages, read another user's private key,
  or forge a message that verifies under another user's pinned public key.
- **Server-side requirements:** authorization on every message read/write,
  per-user rate limits, body-size limits, and generic authentication errors.
- **Residual:** usernames are public identifiers; a user can be messaged by
  anyone who knows the username unless the product adds blocking/allow-lists
  (not in the MVP).
- **Accepted username enumeration:** any client can learn whether a username
  exists. Registration returns `409` for a taken name, and the authenticated
  key directory returns `404` for an unknown name and the public key for a known
  one. This is an accepted property of a public username registry, not a
  vulnerability; it supports contact discovery and pre-registration checks. The
  key directory still requires a session.

### 3.6 Local attackers and client-side compromise

- **XSS, malicious browser extension, compromised dependency, or a hostile
  page in the same origin** can read the unwrapped key while the vault is open
  and can call the client's crypto functions.
- **Mitigations:** a strict Content-Security-Policy that runs only files from
  the app's own origin, a Permissions-Policy that turns off the camera,
  microphone, location, and other features Parley does not use, no third-party
  scripts, dependency pinning and review, and treating the client bundle as part
  of the trusted computing base. The server sends both policies whenever `DEBUG`
  is off. The interactive API docs load
  a script from a public CDN, so they are served only when `DEBUG` is on.
- **Not provided:** protection from a compromised browser, OS, or extension.

### 3.7 Web delivery of the client

- **Capability:** the host serves the JavaScript that becomes the trusted
  client. A malicious or compromised host, CDN, deployment pipeline, or
  dependency can serve modified code.
- **Can:** read the unlocked key and plaintext from the running page, capture
  the password as it is typed, forge or suppress safety-number warnings, and
  alter the UI to hide a key change.
- **Protocol cryptography cannot stop this.** End-to-end encryption protects
  stored data from the server; it does not protect a user from a client that has
  been rewritten. Parley's guarantees hold against passive observers, an
  honest-but-curious server, and storage breaches. They do **not** hold against
  an actively malicious app host.
- **XSS is the same boundary.** Script injected into the app can read the
  unlocked key and every password field. The key-protection model does not
  survive script injection. The Content-Security-Policy makes injection harder.
  It is not a defense against the host, which could change or remove it.
- **The headers protect only what the server itself hands out.** If the web app is
  hosted somewhere else, such as a static file host, the browser uses that host's
  headers for the page, and the ones Parley's API sends do nothing for it. That
  host must then send the same headers (`BROWSER_PROTECTIONS` in
  `backend/app/main.py`), with the API's address added to `connect-src`.
- **Roadmap mitigations:** native clients with signed binaries; Subresource
  Integrity plus pinned builds; reproducible builds so a user can verify that a
  deployed bundle matches reviewed source. None of these is implemented. Until
  then, a user who does not trust the host cannot safely use the hosted web app.

### 3.8 A hostile web page

- **Capability:** a page on another origin can make the user's browser send
  requests to the API. The session cookies are `SameSite=Lax`, so a cross-site
  `POST` does not carry them, but a page on a sibling subdomain is same-site and
  would.
- **Mitigation:** an exact `Origin` allowlist on every state-changing request
  (PROTOCOL.md section 5.3). A request without `Origin` passes only when it
  cannot use the browser's cookies: one of the four native auth endpoints,
  which neither read nor set cookies, or a well-formed Bearer request whose
  path does not start with `/api/v1/auth`, which the server authenticates by
  the header alone. A page cannot attach an `Authorization` header to a
  cross-origin request, because the CORS policy does not allow that header.
- **Not provided:** protection for an app that shares its origin with other
  content, or from script running in the app's own origin (section 3.6).

### 3.9 Native-client tokens

- **What exists:** the server supports native sign-in with Bearer tokens
  (PROTOCOL.md section 5.4). No native client ships yet.
- **A token thief can:** use an access token until it expires (at most 15
  minutes) or its session is revoked, and redeem a refresh token for a new
  pair. Each refresh returns a refresh token valid for another 30 days, so the
  thief can keep the session alive.
- **Reuse detection:** the thief and the user's app hold the same refresh
  token. Whichever presents it second, more than the grace window after the
  first, revokes every session of the user, browser sessions included, because
  both kinds share one table.
- **Residual:** an app that closes loses its in-memory tokens, so it never
  presents the old one. If the user's app closes before its next refresh,
  reuse detection never fires, and the thief's chain lasts until a refresh
  token goes unused for 30 days. There is no "sign out everywhere" endpoint.
- **The client must:** keep both tokens in memory only, never in device
  storage, logs, or URLs, and send them only over TLS.
- **The server:** rejects a native token as a cookie and a cookie token as a
  Bearer token, and does not log `Authorization` headers (section 5, item 9).

## 4. What the server can and cannot see

### Can see

- Usernames and account creation times.
- Public keys and public-key changes.
- A bcrypt hash of the base64 text of `authSecret` (not `authSecret` itself
  after the request completes, unless the server logs request bodies). The
  `authSecret` salt is public: it is derived from the username.
- Who sends to whom (sender and recipient ids), message timestamps, and message
  counts.
- Nonce and ciphertext sizes. Parley does not pad messages, so ciphertext length
  approximates plaintext length (plaintext length + 16-byte authenticator; the
  24-byte nonce is stored separately).
- IP addresses, user agents, request timing, polling cadence, and error/rate
  limit activity, even if not stored in the application database. The container
  image turns the server's own access log off, but the hosting provider's edge
  still sees all of this and may log it.
- Delivery/queue state, if implemented, and the fact that a message was fetched.
- Account/session metadata needed to operate the service.

### Cannot see

- Message plaintext.
- The private key, the wrapped private-key record, or `wrapKey`.
- The raw password.
- The preimage of `authSecret` from the bcrypt hash.
- Contact pins and safety numbers, unless the client sends them (it should not).
- Decrypted contact names or message history stored only on the device.

### Offline guessing boundary

The server stores `bcrypt(authSecret)`. The `authSecret` salt is public and
derived from `UTF-8("parley/auth/v1:" + username)`, so offline guessing
needs **only** the stored bcrypt hash plus the username. Given a candidate
password, an attacker derives `authSecret` with PBKDF2-HMAC-SHA-256 at 600,000
iterations, base64-encodes it, and bcrypt-compares the result. Recovering
`authSecret` lets the attacker authenticate to the server as that user; it does
**not** decrypt message content.

Message decryption additionally requires the device-only wrapped private-key
record from IndexedDB, because the server never receives that record or the
wrapped key. A server-database compromise therefore permits offline password
guessing but not message decryption. If the attacker also obtains the device
blob, a guessed password yields `wrapKey` and the private key, and message
content follows. This is inherent to password-based key wrapping.

Mitigations: the client enforces a password-strength minimum of zxcvbn score
>= 3 and uses a high KDF cost (600,000 PBKDF2 iterations), and the server stores
only a bcrypt cost-12 hash. Neither mitigation makes a weak or reused password
safe. A strong, unique password remains part of the security contract.

## 5. Trust assumptions

1. TLS is used in production, the client validates certificates, and users do
   not click through certificate warnings.
2. The server enforces authorization, rate limits, body-size limits, and the
   documented data-minimization rules.
3. The served client code is the reviewed code. A malicious or compromised
   server can bypass every client-side guarantee.
4. `libsodium-wrappers`, the browser's Web Crypto implementation, and bcrypt are
   correct and not backdoored. Dependency integrity and update review are
   operational responsibilities.
5. The user's browser, OS, and extensions are not compromised.
6. The client enforces a zxcvbn score >= 3, the user chooses a strong unique
   password, and the user protects the device.
7. The user compares safety numbers out of band when identity assurance matters.
8. Usernames are unique and registration is controlled enough to limit
   impersonation and spam.
9. The server does not log request bodies, cookies, `Authorization`-like
   headers, `authSecret`, or message contents. This is a policy and
   implementation requirement, not a cryptographic guarantee.

## 6. Non-goals and explicit limitations

- **No forward secrecy and no post-compromise security.** The design uses static
  box keys. If a private key is later compromised, an attacker who also has
  recorded ciphertext can decrypt past messages for that identity. There is no
  ratchet, no ephemeral key exchange, and no key erasure schedule.
- **No deniability.** Parley makes no cryptographic or legal deniability claim.
- **No metadata hiding.** The server sees the contact graph, timestamps, sizes,
  and activity. There is no sealed sender, mixnet, cover traffic, or padding.
- **No multi-device support.** The private key is stored only in the browser
  profile that created it. There is no key sync, device enrollment, or
  multi-device history.
- **No key recovery.** Forgetting the password or clearing site data makes the
  private key unrecoverable and history unreadable. There is no recovery key,
  escrow, or server-side wrapped copy. Password reset cannot restore history.
- **Trust-on-first-use key pinning is not authentication.** Parley pins keys on
  first contact and blocks a changed key until acknowledged, but first contact
  is vulnerable to server-side substitution. TOFU is a change-detection
  mechanism; only an out-of-band safety-number comparison provides identity
  assurance, and only if the user actually performs it.
- **No protection from a malicious server serving modified JavaScript.** See
  above. This includes a compromised CDN, dependency, or deployment pipeline.
- **No protection from a compromised endpoint.** Malware, browser extensions,
  XSS, and a compromised OS are outside the model.
- **No group chat.** Only 1:1 conversations are in scope.
- **No disappearing messages or guaranteed secure deletion.** The server may
  retain ciphertext; backups and browser storage may retain copies.
- **No message padding or traffic-analysis resistance.** Ciphertext sizes leak
  approximate plaintext sizes.
- **No anonymity.** Usernames and IP addresses are visible to the server.
- **No spam prevention beyond rate limits.** The sending limits are per account
  (`docs/PROTOCOL.md`, section 8.2), so someone with many accounts gets many
  allowances. There is no blocking.
- **No password policy enforcement on the server.** The server never sees the
  password; the client enforces zxcvbn score >= 3 before derivation.
- **No quantum resistance.**
- **No secure hardware key storage.** The wrapped key is ordinary IndexedDB
  data, not protected by a secure enclave.
- **No formal verification or third-party audit.** This is a portfolio design
  and should not be used for high-risk communication without review.

## 7. Residual risks and open questions

- First-contact key substitution by a malicious server is possible. Safety
  numbers mitigate it only after out-of-band verification.
- A stolen device with a weak password is likely to lose message history.
- A server that serves malicious JavaScript defeats the design.
- Username enumeration and traffic analysis are not fully addressed. Login uses
  a dummy bcrypt verification for unknown usernames and a generic error body, but
  timing and rate limits can still leak information; registration necessarily
  reveals whether a username is taken.
- There is no protocol for key rotation, account deletion, or device migration.
  These need explicit designs before they are claimed.
- `authSecret` is a bearer credential. A server that logs it can authenticate as
  the user to the server, but still cannot forge `crypto_box_easy` messages
  without the private key.
- Message ordering, duplicate delivery, replay, and retention are transport
  concerns. The MVP deduplicates by message id and tolerates reordering, but it
  does not claim exactly-once delivery. Send retries are idempotent only when
  the client reuses the same `client_message_id` with an identical payload.
- Cursors are in memory only. The client never overwrites a stored non-null
  cursor with `null`, and the server echoes the supplied cursor on an empty
  page. This stops a poll at the end of history from re-reading the whole
  conversation and re-acknowledging rows. It is not a delivery guarantee: a
  malicious server can still replay, drop, or reorder rows.
- A malicious server can drop, delay, duplicate, or reorder whole ciphertexts.
  The client detects replays and id swaps only when the authenticated envelope
  `id` disagrees with the row's `client_message_id`; a replayed ciphertext that
  keeps its original id is still a valid old message. Dropped messages are
  undetectable by the client. There is no delivery guarantee, no gap detection,
  and no per-conversation sequence number in the MVP.
- There is no forward secrecy. The static box keypair means a stolen private key
  decrypts every past message whose ciphertext the attacker recorded, and all
  future messages until the user replaces the identity. `sodium.memzero` reduces
  the window for live memory but cannot erase ciphertext already stored by the
  server or copies retained by the JavaScript engine.
- Rate limits key on the direct client IP, or on the address in the header that
  `CLIENT_IP_HEADER` names; an IPv6 address counts as its /64 network. The
  setting is safe only behind a proxy that overwrites that header on every
  request, because a client can forge it otherwise. `X-Forwarded-For` is
  unsuitable: proxies usually append to what the client sent. Behind a proxy
  with the setting unset, every client shares one bucket and one client could
  exhaust it for others.
- Anyone who knows a username can fill that person's inbox while they are away:
  500 waiting messages by default, about 17 minutes of sending from one account.
  Until the person opens the app, everyone else's messages to them are refused
  too. The refusal also tells a sender that the inbox has not been fetched
  lately.
- The safety number proves both parties see the same two public keys; it does
  not prove the keys belong to the humans the usernames suggest. Verification is
  a local boolean on the pinned contact record. The verification panel computes
  the number from the pinned key, never from the key the server presents on that
  request. Accepting a changed key resets `verified` to false. The badge is not a
  server-side claim, is not synced to another device, and is only as trustworthy
  as the device and the out-of-band comparison the user actually performed.
- There is no local message cache. Decrypted history lives in memory only, is
  cleared on lock/logout, and is re-fetched and re-decrypted after a reload. The
  server therefore sees repeated history reads, and a client that closes
  mid-send loses the pending plaintext and ciphertext. The client does not
  persist the recipient key used for each sent message, so after a key change is
  acknowledged, older sent rows may be undecryptable by their sender and appear
  as visible errors.

## 8. Out-of-scope feature checklist

| Feature | Status |
|---|---|
| Forward secrecy / ratchet | Not implemented, not claimed |
| Post-compromise security | Not implemented, not claimed |
| Deniability | Not claimed |
| Metadata protection | Not implemented |
| Multi-device / key sync | Not implemented |
| Key recovery / escrow | Not implemented |
| Group chat | Not implemented |
| Disappearing messages | Not implemented |
| Attachments | Not implemented |
| Read receipts / typing indicators | Not implemented |
| Push notifications | Not implemented |
| Account deletion / key rotation | Not designed |
| Malicious-server code transparency | Not implemented |
