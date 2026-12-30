# Parley

[![CI](https://github.com/pratikpatel3076/parley/actions/workflows/ci.yml/badge.svg)](https://github.com/pratikpatel3076/parley/actions/workflows/ci.yml)

Parley is a 1:1 end-to-end encrypted messenger built as a portfolio project. The
goal is honest engineering judgment: a small system with a protocol that is
specified, a threat model that says what it does not protect, and code that
matches the claims.

> **Status: Experimental. Not audited. Not for protecting anything that matters.**

**Read the Jotter recon first:** [docs/FROM_JOTTER.md](docs/FROM_JOTTER.md) —
what was reused, what was changed, and the raw-password weakness Parley must not
inherit.

## What it is

Parley lets two people register usernames, generate libsodium box keypairs on
their devices, and exchange messages that the server stores as opaque nonce and
ciphertext. A password is split client-side into a local wrapping key and a
separate authentication secret, so the raw password never goes to the server. A
private key is wrapped with PBKDF2-HMAC-SHA-256 and AES-256-GCM and kept in
IndexedDB; messages are encrypted with `crypto_box_easy`. Contact keys are pinned
on first sight (trust on first use), a changed key blocks sending until the user
compares safety numbers and accepts it, and decrypted messages live only in
memory. It is a working MVP, not a hardened product.

## Security properties

| Property | Status | Notes |
|---|---|---|
| Content end-to-end encrypted | Yes | `crypto_box_easy` with a per-identity keypair. The server stores only nonce and ciphertext. |
| Server stores only ciphertext | Yes, for message bodies | The server also stores account metadata, public keys, timestamps, delivery state, and ciphertext lengths. |
| Password never sent | Yes | The client derives `authSecret` from the password and sends only that to the server, which stores a bcrypt hash. `wrapKey` stays local. |
| Secret key never leaves the device | Yes | The private key is wrapped in IndexedDB and unwrapped only in the session vault. It is never sent to the server or put in browser storage, cookies, URLs, or logs. |
| Key pinning (TOFU) plus safety-number verification | Yes | The first seen key is pinned per owner and contact. A changed key blocks sending and decryption until the user compares both safety numbers and accepts. Verification is a local flag on the pinned contact. |
| Malicious-server powers | Drop, delay, reorder; replays deduplicated | A malicious server can withhold, delay, or reorder messages and can replay rows. The client deduplicates by direction and `client_message_id`, and authenticated envelopes detect swapped or reflected ciphertext. The server cannot read plaintext or forge an authenticated message for a pinned key without the key. |
| Forward secrecy | No | There is one static box keypair per identity. Compromise of the secret key decrypts messages that were encrypted to it. |
| Multi-device | No | There is one wrapped key per username per browser profile. There is no device sync or device list. |
| Recovery | No | Losing the password, the browser profile, or the wrapped key loses the identity. There is no reset that restores history. |
| Metadata visible to the server | Yes | Usernames, public keys, IP addresses, request timing, ciphertext sizes, message timing, and acknowledgement state are visible. |
| Web delivery caveat | Weak | The app host can serve modified JavaScript that reads the unlocked key, and XSS defeats the key-protection model. A strict CSP and security headers make XSS harder, but only for a page this server hands out, and not against the host itself. SRI with pinned builds, reproducible builds, and a native client remain roadmap items. |

These are claims about this implementation, not a substitute for review. The
threat model lists the assumptions and residual risks:
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Comparison with Jotter

The reference project and the exact reuse record are in
[docs/FROM_JOTTER.md](docs/FROM_JOTTER.md).

- **Reused:** the browser-side crypto shape (PBKDF2, AES-GCM wrapping, a
  module-level vault), the FastAPI/session layout, and the Docker setup notes.
- **Changed:** Parley separates `authSecret` from `wrapKey` with domain
  separation, never sends the raw password, keeps the wrapped private key on the
  device only, and uses a random device-only KDF salt.
- **Dropped:** Jotter's raw-password signup payload, server-stored wrapped master
  key, non-functional recovery flow, and the entire note-taking domain model.

## Run it locally

### Backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # macOS / Linux
# .venv\Scripts\activate           # Windows PowerShell
pip install -e ".[dev]"
cp ../.env.example .env            # Windows: Copy-Item ../.env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
# put the generated value in .env as SECRET_KEY
uvicorn app.main:app --reload --port 8000
```

`SECRET_KEY` and `DATABASE_URL` are required. The app raises at startup if either
is missing, blank, or a known placeholder. Only `.env.example` is committed;
`.env` is ignored.

Health check: <http://localhost:8000/health>

The dev database is a SQLite file at `backend/parley.db` (relative to the
directory where `uvicorn` runs). The MVP creates tables with `create_all` and has
no migrations. If you change the schema or want a clean slate, stop the server,
delete that file, and restart. The server refuses to start on tables an older
version made, and says which column is missing.

### Frontend

Node.js 24.15.0 is pinned in `frontend/.nvmrc`; use that version (or one that
satisfies Vite's engine requirement) before installing.

```bash
cd frontend
npm ci
npm run dev
```

The dev server runs at <http://localhost:5173> and proxies `/api` to
`http://127.0.0.1:8000` while forwarding the browser's `Origin` header
unchanged.

For local development, the backend's `.env` must set `DEBUG=True` and include
`http://localhost:5173` in `ALLOWED_ORIGINS`, for example:

```dotenv
DEBUG=True
ALLOWED_ORIGINS=["http://localhost:5173"]
```

The backend rejects state-changing requests whose `Origin` is missing or not an
exact allowlist match, so a mismatched port or host fails with `403`. Only
native-app requests may omit `Origin`: the native sign-in endpoints and API
calls that carry a Bearer token (see [docs/PROTOCOL.md](docs/PROTOCOL.md),
section 5.3).

## Deploy it

[docs/DEPLOY.md](docs/DEPLOY.md) puts Parley online for free, with Render for the
server and web app and Neon for the database, and explains how to add it to a
phone's home screen. `Dockerfile` builds the server and the web app into one
image that runs on any container host.

## Testing

The CI badge at the top of this file reports the latest result for `main`. Run
the same checks locally:

```bash
cd backend
.venv/Scripts/python -m pytest -q   # Windows
.venv/bin/python -m pytest -q       # macOS / Linux

cd ../frontend
npm run typecheck
npm test
npm run build
```

The backend suite covers configuration, authentication and session rotation
(browser cookies and native Bearer tokens), message storage, ciphertext limits,
and Origin validation. The frontend suite
covers crypto, storage, session, messaging, auth UI, chat UI, and safety-number
verification.

CI also runs the backend suite on PostgreSQL. To do the same, point
`TEST_DATABASE_URL` at an empty database, for example
`postgresql://postgres:postgres@127.0.0.1:5432/parley_test?sslmode=disable`.

The production build code-splits libsodium, the Parley crypto layer, and the
password-strength dictionaries into lazy chunks; `npm run build` prints the
actual sizes.

## Demo walkthrough

Use two browser profiles (or one normal window and one private window) so each
has its own IndexedDB identity.

1. **Register two users.** In profile A register `alice`, in profile B register
   `bob`. Both passwords stay local; the server sees only the derived
   authentication secret.
2. **Chat both ways.** In alice's **Open a conversation** box, enter `bob` and
   click **Open**, then send a message. Do the same on bob's side with `alice`.
   Polling runs every 5 seconds while the tab is visible. Reload a tab to show
   that no plaintext is cached: history is re-fetched and decrypted.
3. **Verify safety numbers.** In alice's header, click **Verify**, read the
   12 groups of 5 digits to bob over a call or in person, and compare. Do the same
   on bob's side; the numbers match. Tick the checkbox and click **Mark as
   verified**. The header badge changes to **Verified**. **Remove verification**
   clears the local flag.
4. **Break the server and retry.** Stop the backend. Send a message; it becomes a
   failed row with a **Retry** button. Start the backend again and click
   **Retry**. The same encrypted payload is sent again, so the server's
   idempotency check cannot create a duplicate.
5. **Force a key change.** The server rejects re-registering an existing
   username with `409`, so clearing site data and registering the same name again
   does not change the key. Replace bob's stored public key in the development
   database instead (the development-only script in the next section does this).
   Profile A then sees a key-change banner with the old and new safety numbers,
   blocks sending, and resets verification. Compare out of band and accept only
   if the new number is expected.

### Simulating a malicious server (development only)

`backend/scripts/simulate_key_swap.py` replaces a user's stored public key with
a random 32-byte key so the key-change path can be exercised without a second
account. It saves the original key to a JSON file in the system temp directory
and refuses to run unless `DEBUG=True` and `APP_ENV` is not `production`. It
supports SQLite only and requires an explicit `--yes`. Without `--yes` it prints
the database path, username, storage type, and both keys, then exits without
writing anything.

```bash
cd backend
.venv/Scripts/python scripts/simulate_key_swap.py swap bob --yes   # Windows
.venv/bin/python scripts/simulate_key_swap.py swap bob --yes       # macOS / Linux
# switch to the other profile and compare the new safety number
.venv/Scripts/python scripts/simulate_key_swap.py restore bob --yes
```

Use `restore` to put the original key back. The script handles both the BLOB
storage used by the real schema and base64 text storage.

## Limitations and roadmap

Known limits:

- No forward secrecy or post-compromise security.
- No multi-device support, device list, or key recovery.
- No group chat, attachments, disappearing messages, or read receipts.
- No metadata hiding; the server sees who talks to whom and when.
- The server can drop, delay, or reorder messages and can replay rows.
- No protection from a malicious app host serving modified JavaScript.
- Ciphertext sizes leak approximate plaintext sizes.
- No local message cache; a reload re-fetches and decrypts history.
- An account can send 30 messages a minute and 500 a day, and 500 can wait for
  someone who has not opened the app. There is no blocking, so a stranger can use
  up that space.
- On a phone it is still the web app: no notifications, and messages arrive only
  while it is open.

Roadmap:

- Double ratchet for forward secrecy and post-compromise security.
- Argon2id for password derivation.
- WebSocket delivery with authenticated resume instead of polling.
- SRI with pinned builds, and reproducible builds.
- A native client to remove the web-delivery caveat. The server side of native
  sign-in is in place ([docs/PROTOCOL.md](docs/PROTOCOL.md), section 5.4).
- Database migrations instead of `create_all`.
- Blocking, and other abuse controls beyond the sending limits.
- Key history across key changes so older sent rows remain readable.
- Multi-device support and an explicit recovery design, if either is added.

## Stack

| Layer | Technology |
|---|---|
| Frontend | Vite, React, TypeScript, Tailwind CSS, Zustand |
| Frontend tests | Vitest, Testing Library, jsdom |
| Backend | FastAPI, Python 3.13, SQLAlchemy async |
| Database | SQLite in development, PostgreSQL (`asyncpg`) when hosted; CI runs the backend suite on both |
| Backend tests | pytest, httpx2 `TestClient` and `AsyncClient` |
| Crypto | libsodium-wrappers for messaging; Web Crypto PBKDF2 + AES-256-GCM for private-key wrapping |
| Transport | REST + polling |

## Project layout

```
parley/
├── backend/
│   ├── app/
│   │   ├── api/          HTTP routes
│   │   ├── core/         settings and fail-fast config
│   │   ├── db/           async engine and session dependency
│   │   ├── main.py       FastAPI application
│   │   └── web.py        serves the built web app
│   └── tests/            pytest suite
├── frontend/
│   ├── public/           app icon and manifest
│   ├── src/
│   │   ├── api/          typed HTTP client with refresh
│   │   ├── components/   auth screens and chat UI
│   │   ├── crypto/       libsodium/Web Crypto primitives and storage
│   │   ├── messaging/    API shapes, engine, in-memory store
│   │   ├── session/      vault, session store, lazy crypto loader
│   │   ├── App.tsx       auth/chat switching
│   │   └── test/         vitest setup
│   └── vite.config.ts    Vite, Tailwind, and vitest config
├── docs/
│   ├── DEPLOY.md         hosting guide
│   ├── FROM_JOTTER.md    recon and reuse record
│   ├── PROTOCOL.md       protocol specification
│   └── THREAT_MODEL.md   assets, adversaries, limits
├── .env.example
├── .gitignore
├── CHANGELOG.md
├── Dockerfile            server and web app in one image
├── README.md
└── render.yaml           Render service definition
```

## Documentation

- [docs/DEPLOY.md](docs/DEPLOY.md) — hosting on Render and Neon, the wake-up
  ping, and phone setup.
- [docs/FROM_JOTTER.md](docs/FROM_JOTTER.md) — exact Jotter key derivation,
  signup/login payloads, auth setup, backend layout, Docker setup, and the
  Reused/Changed/Dropped record.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — registration, login, private-key
  wrapping, message encryption, key pinning, safety numbers, endpoints, data
  model, and polling transport.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) — assets, adversaries, what the
  server can and cannot see, trust assumptions, and non-goals.
- [docs/SECURITY_FINDINGS.md](docs/SECURITY_FINDINGS.md) — the weaknesses found
  and fixed during development, with commits and tests, plus the known
  unresolved limits.

## Security

Parley is experimental and unaudited. Report vulnerabilities through the
private flow described in [SECURITY.md](SECURITY.md); do not open a public issue
for a vulnerability. The known limits are in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and the fixed findings are in
[docs/SECURITY_FINDINGS.md](docs/SECURITY_FINDINGS.md).

## License

Parley is released under the [MIT License](LICENSE).
