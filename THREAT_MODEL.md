# Ghost Paper: Threat Model

Scope: 500 centres (about 20% offline at release), 3,000-question bank, one distinct 90-question paper per centre, 3-of-5 trustee release. All probabilities in the research PDF (e.g. "80% insider success", "~25% stolen credential", "~8% collusion") are **illustrative modelling assumptions, not measured rates**. News incidents cited there are not relied on here.

## Assets
Question bank; per-centre papers (`make_papers`); master key (Shamir-split); per-centre keys (`derive(master, b"key%d")`); signing key; centre credentials; audit log; Merkle root of papers.

## Actors, attacks, controls, residual risk

| Actor | Attack | Control (ghost.py / timelock.py) | Residual risk |
|---|---|---|---|
| Insider setter | Leaks questions they wrote or can see | `make_papers` caps a setter at 6 of 90 per paper (`SETTER_CAP`), so one setter exposes a minority of any paper; leaks are traced via `match_items` + `attribute` | Setter knows their own questions pre-release. A leak of a few items is ambiguous: many centres share any one question, so attribution returns an ambiguity set (`attribute()["ambiguous"]`), not a single name. Needs several items to narrow down |
| Stolen centre credential | Use a centre's credential to read its paper | Token key is XOR-masked with the centre credential (`release_token`, `_mask`), so a token alone decrypts nothing; paper bound to centre via AES-GCM AAD `(c, pid)` (`seal`); each centre has its own key | Credential theft exposes only that centre's one paper, and only after T. Attribution points at that centre |
| MITM / token replay | Capture or replay a token, swap token and ciphertext | Ed25519 signature over the body (`open_token`, forgery raises); `now < T` check; AAD binds centre and paper so a swapped ciphertext fails; end-to-end ciphertext is useless in transit | A captured token replayed at the correct centre after T just yields that centre's own paper. No single-use nonce or revocation is implemented in the offline path |
| 3-of-5 trustee collusion | Three trustees combine shares before T | Software `Trustee.release` refuses before T, but that is only a policy check. **`timelock.py`**: shares are distributed as time-locked ciphertexts (`lock_shares`); `open_combined` needs 3 shares AND the beacon round secret, so colluders hold nothing usable before round R. Tests prove each half alone fails | Sim only. Real tlock moves trust to the beacon group (below). Colluding trustees who already hold a raw share (before wrapping) or the dealer at split time defeat it, so the split and wrap must be done in one ceremony with the raw master destroyed |
| Bank tampering | Insert or alter questions or papers | `paper_hash` leaves committed in a Merkle root (`merkle`, `verify_proof`); `AuditLog` is hash-chained, `verify()` detects edits | Tampering before the root is published is not detectable; the root should be witnessed externally. A hash chain detects but does not prevent, and a full rewrite of the log is possible if its head is not anchored elsewhere |
| Offline centre handling | Centre holds ciphertext for days; physical theft or staff copy | Offline centre has only a sealed paper and a 105-byte token (`release_token`, within the 200-byte limit); useless without credential and time | After decryption, anything printed or displayed can be photographed. **Cannot be prevented cryptographically.** Only deterrence plus attribution. Centre clock is trusted locally (`open_token` uses the supplied `now`); a centre with a wound-back clock could open early if it already holds token and credential, so tokens should be delivered close to T |
| DoS | Block release, delete ciphertexts, withhold trustees or beacon | Ciphertexts are replicated and offline-capable; any 3 of 5 trustees suffice (2 may be down) | If 3+ trustees are unreachable or the beacon is down, release is delayed. Fail-safe (no leak), not fail-operational. Needs a documented manual fallback |

## Declared trust assumptions
1. **At least 3 of 5 trustees do not collude before T**, with the time-lock as defence in depth: collusion requires also breaking the beacon.
2. **Beacon honest majority:** in real drand/tlock, a threshold of beacon nodes must not produce the round-R signature early. In this repo the beacon is a simulation (`BeaconSim`, HMAC), so this assumption is not tested by it.
3. **Centre credentials are kept secret** and pre-registered over a trusted channel.
4. **Clock sync within X:** we assume X of about 30 s (one beacon period; the figure is a placeholder to be set by the organisers). Centres and the beacon must agree on T to within X, otherwise early or late opening occurs.
5. The master and the split ceremony are honest and the raw master is destroyed after sharing and wrapping.
6. Crypto primitives (AES-GCM, HKDF, Ed25519, SHA-256) and the `cryptography` library are sound.

## Honest limits
- Single-question leak attribution is ambiguous; confidence grows with the number of leaked items and with how much of the paper is distinct per centre. Fabricated or altered items are down-weighted but not eliminated. Mixed leaks from several centres are only approximated by greedy cover.
- Attribution is evidence, not proof of guilt (a centre may be a victim of an insider or a stolen printout).
- Physical leaks after decryption cannot be prevented.
- The time-lock here is a simulation; no real BLS/IBE is implemented. Shamir arithmetic is plain (no verifiable secret sharing), so a malicious trustee could submit a bad share and cause a wrong key (DoS), not a leak.

## Update after penetration testing (overrides anything above that disagrees)

- `timelock.py` is a stand-alone simulation and is **not** wired into the API. Early release is currently stopped only by the server clock and the need for 3 trustee shares: any 3 colluding trustees with a bundle, credential access and the server could open early.
- Whoever runs first-boot setup, or holds `GP_STATE_KEY`, can read every paper. Run setup on an offline machine.
- A wrong or manipulated server clock permits early release.
- Audit truncation is detectable only against a head and length that someone outside the server wrote down (`/state` publishes both).
- Centres unlock with `unlock.py` and must get the Merkle root from outside the server.
- Software cannot stop: photos or dictation after opening, colluding centres comparing copies, retyped leaks removing the marks. Attribution names a copy, never a person.

## Later additions

- The server now signs checkpoints of the audit log and an exam certificate with a stable Ed25519 key, and the public Verify page checks them in the browser. That makes truncating or rewriting the log detectable by anyone who pinned the key, not only by someone who wrote the head down. It still can't stop a server that refuses to answer.
- Two-step sign-in (TOTP) is available for every account. The admin can clear it for a lost phone; the admin's own is cleared on the server with `python manage.py clearmfa admin`.
- Leak forensics. Each screen view or printout of an opened paper is a numbered copy: the server logs time, IP, browser and a per-browser device id, and gives the browser a secret-keyed plan of invisible copy marks (U+2060/U+2063 on 12 words per question), plus a visible watermark. A copy-paste leak names the copy; a photo shows the watermark; a retyped leak still names the centre. Copy marks can't be forged for another copy without the exam secret, and random mark characters match no copy. A leak that is mostly one setter's questions and that no single paper explains is flagged as pre-seal; if one paper explains it the centre stays the suspect, because a centre leaker can pick one setter's questions to shift blame (found by our own attack). Question order is shown as a hint and never moves the ranking, because a leaker can sort lines like a rival's paper (our attack framed the rival 15 times out of 15 before this fix). Residual: a leaker who strips invisible characters and crops the watermark is back to centre level; a device id is a browser's local storage value, not proof of a person.
- Demo mode (`python manage.py demo on`) publishes one shared password for nine accounts on purpose. Anyone can sign in as a trustee, registrar, investigator or centre while it is on. Never leave it on for a real exam.
