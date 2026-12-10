# Ghost Paper API (v2: logins and roles)

All JSON. Same origin only. Every state-changing request (POST) must send header `X-GP: 1` (CSRF guard) and, where marked, a valid session cookie.
Session = HttpOnly, Secure (on https), SameSite=Strict cookie `gp_session`, 8 h. Errors: `{"detail": "..."}` with 400/401/403/404/409/413/422/429.

## Roles

| Role | Username | Can |
|---|---|---|
| `admin` (exam controller) | `admin` | see everything public, list users, demo: set clock, reset demo |
| `trustee` | `trustee1` .. `trustee5` | approve release with own share (index comes from the login) |
| `registrar` | `registrar` | look up a centre's pre-registered credential (to hand to that centre) |
| `centre` | `centre-0` .. `centre-499` | own bundle, proof, token; unlocks the paper **in the browser** |
| `investigator` | `investigator` | leak search, audit log, demo leak generator |

## Public (no login)
- `GET /api/state` → `{centres, papers, questions, merkle_root, release_time, clock, approvals:[1,3], released, audit_len, audit_head, pubkey_hex, demo, claude}`
- `GET /centres` → `[{id, offline}]` (500)
- `GET /fairness` → `[{theta, min, max}]`
- `GET /centre/{c}/proof` → `{centre, bundle_hash, root, proof:[{sibling, right}]}`
- `GET /centre/{c}/bundle` → `{centre, sealed_hex, pubkey_hex, proof}` (public by design: useless without token + credential)
- `GET /centre/{c}/token` → 403 until released, then `{centre, token_hex, bytes, sms}` (public by design, like an SMS)
- `GET /flow` → live pipeline counters for the animation: `{bank, papers, sealed, downloaded_hint, approvals, released, opened, leaks_traced}`

## Auth
- `POST /auth/login {username, password}` → sets cookie, `{username, role, centre, must_change}`. 10 failures per username per 15 min → 429.
- `POST /auth/logout` → clears cookie.
- `GET /auth/me` → `{username, role, centre}` or 401.
- `POST /auth/password {old, new}` (login) → new must be 10+ chars.
- `GET /auth/demo-accounts` → demo only: `[{username, role, password}]` (a few: admin, trustee1-5, registrar, investigator, centre-7, centre-42). 404 when not demo.

## Trustee (login: trustee)
- `POST /trustee/approve {share_hex}` → `{approvals}`. 403 before release time. 401 wrong share. Third valid approval releases automatically.
- `GET /trustee/demo-share` → demo only: `{share_hex}` for this trustee (real trustees keep it offline and paste it).

## Registrar (login: registrar)
- `GET /registrar/credential/{c}` → `{centre, cred_hex}` (audit-logged).

## Centre (login: centre-N)
- `GET /centre/me` → `{centre, offline, released}`
- `GET /centre/me/credential` → demo only: `{cred_hex}` (in real use the registrar hands it over on paper).
- Unlock happens in the browser (WebCrypto), the credential never leaves the device. Algorithm, all byte-exact:
  1. token = 105 bytes: `body = token[0:41]`, `sig = token[41:105]`. Verify Ed25519 `sig` over `body` with `pubkey_hex` (raw 32-byte key, WebCrypto `importKey('raw', ..., {name:'Ed25519'})`).
  2. body = `ver(1) | centre(2, big-endian) | paper(2, BE) | T(4, BE) | masked_key(32)`. Require ver==1, centre == mine, now >= T (use `/api/state.clock`).
  3. mask = HKDF-SHA256(ikm = credential 32 bytes, salt = 32 zero bytes, info = ASCII "mask", length 32).
  4. key = masked_key XOR mask.
  5. sealed = bytes of `sealed_hex`: `nonce = sealed[0:12]`, `ct = sealed[12:]`; AES-GCM decrypt with key, iv = nonce, additionalData = `centre(2,BE) | paper(2,BE)` (paper == centre).
  6. plaintext = UTF-8 JSON array of 90 question strings.
- `POST /centre/me/opened` → tells the server the centre opened its paper (audit log only). Body `{}`.

## Investigator (login: investigator)
- `POST /leak {items:[str]}` → `{matched_ids, fabricated, top:[{centre, posterior}], ambiguous, cover, entropy_bits, confidence, claude, rescued_by_claude}`
- `GET /audit?offset=-1` → `{valid, head, total, offset, milestones, entries:[{event, hash}]}`
- `GET /demo/leak/{one|partial|mixed}` → demo only: `{truth, items}`

## Admin (login: admin)
- `GET /admin/users` → `[{username, role, centre, last_login}]`
- `POST /clock {now}` → demo only.
- `POST /demo/reset` → demo only: clears approvals, release, opens; clock back to 0.
