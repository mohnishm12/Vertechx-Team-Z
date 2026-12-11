# Ghost Paper API

All JSON. Same origin only. Every POST must send header `X-GP: 1` (CSRF guard). Session = HttpOnly, Secure (on https), SameSite=Strict cookie `gp_session`, 8 h.
Errors: `{"detail": "..."}` with 400/401/403/404/409/413/422/429. Times are Unix seconds (real clock; no simulated clock).

## Lifecycle (`phase`)
1. `setup`: no exam yet. Admin signs in (first password comes from the operator), creates accounts, then seals an exam with a release time.
2. `sealed`: 500 encrypted papers exist. Each trustee claims their key share **once**. Registrar hands centre credentials over offline. Centres can download and verify their bundle.
3. `released`: after the release time, 3 of 5 trustees approve with their share; the third approval releases. Centres fetch the 105-byte release code and unlock in the browser.
Admin can archive the exam and go back to `setup` (audit log keeps going).

## Accounts and roles
Usernames are fixed by role: `admin`, `registrar`, `investigator`, `trustee1`..`trustee5`, `centre-0`..`centre-499`.
Accounts are created only by the admin, with a temporary password; the user must change it at first sign-in (until then every call except `/auth/me`, `/auth/password`, `/auth/logout` answers 403 `change your temporary password first`).

## Public (no login)
- `GET /api/state` → `{phase, centres, papers, questions, merkle_root|null, release_time|null, now, approvals:[1,3], released, audit_len, audit_head, pubkey_hex|null, claude}`
- `GET /flow` → `{phase, bank, setters, papers, sealed, offline, shares_claimed, approvals, released, opened, leaks_traced}` (counters for the "how it moves" view)
- `GET /centres` → `[{id, offline}]` (500)
- `GET /fairness` → `[{theta, min, max}]` (404 in setup)
- `GET /centre/{c}/proof` · `GET /centre/{c}/bundle` · `GET /centre/{c}/token` (404 in setup; token 403 until released). Shapes as before:
  - proof `{centre, bundle_hash, root, proof:[{sibling, right}]}`
  - bundle `{centre, sealed_hex, pubkey_hex, proof}`
  - token `{centre, token_hex, bytes, sms}`

## Auth
- `POST /auth/login {username, password}` → sets cookie, `{username, role, centre, must_change}`. 10 failures per username per address per 15 min → 429.
- `POST /auth/logout` → clears cookie and ends every session of that user.
- `GET /auth/me` → `{username, role, centre, must_change}` or 401.
- `POST /auth/password {old, new}` → new must be 10+ chars and different; returns a fresh cookie.
- `GET /demo/sample-leak` (demo investigator only, after release) → `{lines, centre, copy}`: five questions as a random opened copy shows them, invisible marks kept, plus the true source so the demo can check the trace. 404 for real accounts.
- `POST /admin/exam` also takes `release_in` (1-60, demo Chief Controller only, 403 otherwise): trustees can approve that many seconds after sealing finishes; `release_at` is then ignored. The demo seal form sends 5.
- `POST /demo/sample-bank` (demo registrar only, before sealing) → bank info with `name: "demo-sample-jee-question-paper"`: makes 3,000 original JEE-style questions (10 topics x 300, 40 setters x 75, from `jee_bank.py` templates, none copied from a real paper) and stores them encrypted in the database exactly like an upload. Never written to a file or downloadable. 404 for real accounts, 409 once sealed.
- `GET /auth/demo-accounts` → `{password, accounts:[...]}` only while the owner has demo sign-ins switched on (`python manage.py demo on`); 404 otherwise. Includes `controller`, a demo Chief Controller (admin role) that can manage demo accounts only (403 on real ones). The password here is public on purpose, so only use it on a trial deployment and run `python manage.py demo off` afterwards.
- `GET /demo/secret` (signed in as a demo trustee or demo centre, demo mode on) → `{share_hex}` or `{cred_hex}` for the one-tap **Paste demo share** / **Paste demo credential** buttons. 404 for real accounts and when demo mode is off; 403 for other roles.

## Admin
- `GET /admin/users` → `[{username, role, centre, last_login, must_change, mfa}]`
- `POST /admin/users {username, password}` → create, or reset an existing user's password (temporary, must change). Not for `admin` itself.
- `POST /admin/users/{username}/delete` → remove an account (not `admin`).
- `POST /admin/exam {release_at, bank_sha, bank_csv}` → seal a new exam (only in `setup`; release_at in the future). Uses the bank the registrar uploaded, and only if `bank_sha` equals the `sha256` in the brief the admin approved (409 if the registrar replaced the bank since); `bank_csv` (header `topic,setter,difficulty,text`, 3000 rows) is optional and overrides it. 422 if neither. Takes ~10 s. Body up to 2 MB. Trustee accounts cannot be reset or deleted while an exam is sealed (409).
- `POST /admin/exam/archive {confirm: "ARCHIVE"}` → back to `setup`.
- `GET /audit?offset=-1` (also investigator) → `{valid, head, total, offset, milestones, entries:[{event, hash}]}`

## Trustee
- `GET /trustee/me` → `{trustee, claimed, approved}`
- `POST /trustee/claim` → `{share_hex}` **once**; the server deletes its copy. Second call → 410 `already claimed`.
- `POST /trustee/approve {share_hex}` → `{approvals}`. 403 before release time, 401 wrong share. Third valid approval releases.

## Registrar
- `POST /registrar/bank {bank_csv}` → the brief: `{questions, topics, setters, sha256, by, at, difficulty:[count per level 1-5], papers, per_paper, per_topic, setter_cap, target:[expected marks for a weak, average, strong student], tolerance}`. Never question text. Only in `setup` (409 once sealed). Validated, stored encrypted, replaces any earlier upload; deleted when the exam is sealed (it then lives only inside the sealed exam). Body up to 2 MB.
- `GET /registrar/bank` (registrar or admin) → same info, or `{}` if nothing is waiting.
- `GET /registrar/credential/{c}` → `{centre, cred_hex}` (audit-logged).

## Centre
- `GET /centre/me` → `{centre, offline, released, opened}`
- `POST /centre/me/opened` → body `{}`; records the open (403 before release). Kept for offline-built clients; the browser uses `/centre/me/copy`.
- `POST /centre/me/copy {kind: "screen"|"print", device: 32 hex}` → `{copy, kind, at, plan}`. Registers a numbered copy (time, IP, browser, device id) and counts as opening. `plan[i]` is `[[word index, symbol], ...]` for question i: glue U+2060 (bit 0) and/or U+2063 (bit 1) to that word. 403 before release, 429 after 50 copies per centre.
- Unlock in the browser (the credential never leaves the device):
  1. token = 105 bytes: `body = token[0:41]`, `sig = token[41:105]`. Verify Ed25519 `sig` over `body` with `pubkey_hex`.
  2. body = `ver(1) | centre(2, BE) | paper(2, BE) | T(4, BE) | masked_key(32)`. Require ver==1, centre == mine, `now >= T` (T from the token, `now` from `/api/state`).
  3. mask = HKDF-SHA256(ikm = credential 32 bytes, salt = 32 zero bytes, info = ASCII "mask", length 32).
  4. key = masked_key XOR mask.
  5. sealed: `nonce = sealed[0:12]`, `ct = sealed[12:]`; AES-GCM decrypt, additionalData = `centre(2,BE) | paper(2,BE)`.
  6. plaintext = UTF-8 JSON array of 90 question strings.

## Investigator
- `POST /leak {items:[str]}` → `{matched_ids, fabricated, top:[{centre, posterior}], ambiguous, cover, entropy_bits, confidence, claude, rescued_by_claude, source, setter, clues, copy_match, copies, copy_note}` (404 in setup)
  - `source`: `centre`, `centres` (two papers), `bank_or_centres` (three or more: collusion or a pre-seal leak), `setter` (mostly one setter's questions; points before sealing), `none`.
  - `setter`: `{name, count, of, flagged}` for the setter with the most leaked questions (3+ lines). Flagged only when no single paper explains the leak.
  - `clues`: which evidence was used: `questions`, `marks` (centre marks), `order` (the one candidate centre whose paper lists the lines in this order, or `null`; a hint only, it never moves the ranking because a leaker controls line order), `copy`.
  - `copy_match`: `{copy, kind, at, ip, ua, device, marks}` when the copy marks fit exactly one copy of the source centre's paper, else `null` with the reason in `copy_note`.
- `GET /investigator/copies/{c}` → every registered copy of centre c's paper.
- `GET /audit` (see admin)

## Static
- `GET /` → the app. `GET /static/<file>` → fonts/images shipped with it (CSP allows `font-src 'self'`, `img-src 'self' data:`).

## Transparency and two-step sign-in

### Public transparency (no sign-in)
- `GET /api/checkpoint?nonce=<up to 64 lowercase hex>` → `{exam_id, audit_len, audit_head, merkle_root, release_time, at, nonce, log_pub, sig, message}`. Send a fresh random nonce to prove the answer is live, not replayed.
  `message` is the exact UTF-8 text that was signed:
  `ghostpaper-checkpoint-v1\n{exam_id or -}\n{audit_len}\n{audit_head}\n{merkle_root or -}\n{release_time or 0}\n{at}\n{nonce or -}`. Display values parsed from `message`, not the plain JSON fields: only `message` is signed.
  `sig` = Ed25519 signature (hex, 64 bytes) over `message`, by the server's log key; `log_pub` = that public key (hex, 32 bytes).
  The log key is stable for the deployment, so anyone can pin it. It comes from `GP_LOG_SIGNING_KEY` (64 hex) when set, else it is derived from the state key.
  The browser verifies with WebCrypto `crypto.subtle.importKey("raw", pub, {name:"Ed25519"}, false, ["verify"])` then `verify("Ed25519", ...)`.
- `GET /api/certificate` → the signed exam certificate (404 before an exam is sealed):
  `{exam_id, sealed_at, release_time, centres, papers, questions, merkle_root, token_pub, share_hashes: [5 hex], log_pub, sig, message}`.
  `message` = `ghostpaper-certificate-v1\n` + the JSON of every other field except `sig` and `message`, keys sorted, no spaces (`json.dumps(sort_keys=True, separators=(",",":"))`). Same Ed25519 log key.
  `token_pub` is the key that signs the SMS release token; `share_hashes` are SHA-256 of each trustee share, so a trustee can check their share offline.

### Two-step sign-in (TOTP, RFC 6238: SHA-1, 6 digits, 30 s; works with Google Authenticator, Authy, 1Password, Microsoft Authenticator)
- `GET /auth/me` now also returns `mfa: true|false`.
- `POST /auth/mfa/setup {password}` (signed in, password already changed) → `{secret, otpauth_uri}`. 401 if the password is wrong. `secret` is base32. Not active until enabled.
- `POST /auth/mfa/enable {code}` → `{ok}`; 401 on a wrong code, 429 after 10 wrong codes in 15 min.
- `POST /auth/mfa/disable {code}` → `{ok}`; needs a current code.
  Both sign the account out everywhere else and set a fresh session cookie on this browser.
- `POST /admin/users/{name}/mfa/clear` (admin) → `{ok}`: lost phone. Works for trustees even while sealed (password and key share untouched); signs that account out. 404 if two-step isn't on. The admin's own: `python manage.py clearmfa admin` on the server.
- `POST /auth/login {username, password, code?}`: if the account has two-step sign-in and the password is right but `code` is missing → 401 `{"detail": "code required"}`; wrong code → 401 `{"detail": "wrong code"}`. Wrong codes count toward lockout. A code can't be used twice.
- When the admin resets an account (POST /admin/users), its two-step sign-in is switched off with it.
