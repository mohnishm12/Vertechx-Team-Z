<img src="docs/logo.svg" width="72" alt="Ghost Paper logo">

# Ghost Paper

**Team Z · ASTRA 2026 · VertechX14** · live at https://ghost-paper.vercel.app

Exam papers leak. Usually nobody finds out where from. We built Ghost Paper to fix both halves of that.

- Every one of 500 centres gets its own 90-question paper, built from a bank of 3,000 questions, and all papers are equally hard.
- Papers stay sealed until exam time, and even then they only open when 3 of 5 trustees agree.
- Centres with no internet still open their paper: the unlock code is 105 bytes and fits in one SMS.
- Anyone can check their paper was not swapped.
- If questions leak, we trace them back to the centre they came from, and we say how sure we are.

Backend is Python (FastAPI + `cryptography`). The frontend is a single HTML file, no build step.

## What's in the app

- One desk per role: Chief Controller (admin), registrar, five trustees, 500 centres and an investigator.
- A public **Verify** page anyone can open without signing in. It checks a signed checkpoint of the audit log (with a fresh nonce, so it can't be a replay), the signed exam certificate, a centre's Merkle proof, and whether a trustee's key share is the one that was sealed. All of it runs in your own browser.
- Two-step sign-in with any authenticator app (TOTP).
- Light and dark themes, a frosted-glass look, and it works on a phone. Centre screens also come in Hindi.
- The pitch deck lives in [`pitch/`](pitch/).

## Quick start

```powershell
pip install -r requirements.txt
$env:GP_STATE_KEY = python -c "import os;print(os.urandom(32).hex())"   # keep it secret, keep it stable
$env:GP_ADMIN_PASSWORD = "pick-a-temporary-password"
python -m uvicorn api:app --port 8000
```

Open http://localhost:8000 and sign in as `admin` with that temporary password. You will be asked to set a new one.

## Running an exam

1. **Accounts.** In the admin console create `trustee1`..`trustee5`, `registrar`, `investigator` and one `centre-N` per centre, each with a temporary password. Everyone sets their own password at first sign-in.
2. **Seal.** The registrar uploads the question bank from their desk (it is checked and stored encrypted until sealing). The admin picks the release date and time and seals; the admin can also attach the bank directly. The bank is a CSV `topic,setter,difficulty,text`, 3,000 rows: 10 topics x 300, 40 setters x 75). Pressing **Seal exam**: 500 papers are built and encrypted; the master key is thrown away. For a trial run, `samples/question-bank-sample.csv` is a synthetic bank (`python manage.py samplebank > bank.csv` makes a fresh one).
   While an exam is sealed, trustee accounts are locked: not even the admin can reset or replace one.
3. **Keys.** Each trustee signs in once and claims their key share. It is shown once and the server deletes its copy.
4. **Credentials.** The registrar looks up each centre's credential and hands it over offline (printed slip).
5. **Release.** After the release time, 3 of the 5 trustees approve with their share. The third approval releases.
6. **Open.** Each centre fetches the 105-byte release code (or gets it by SMS) and unlocks its paper in the browser with its credential.
7. **Leaks.** The investigator pastes leaked lines and gets the source centre with a probability, and, for a copy-paste leak, the exact screen or printout it came from (time, device, address).
8. **Next exam.** Admin archives the exam; the audit log keeps going.

On Vercel: set `GP_STATE_KEY`, `GP_ADMIN_PASSWORD` and `GP_HOSTS` (e.g. `*.vercel.app`), attach a Postgres database (`DATABASE_URL`), deploy. Every instance shares the same state.

## Trying it with demo accounts

For a trial run you can switch on test accounts that all share one password:

```powershell
$env:GP_DEMO_PASSWORD = "pick-one-10-plus"
python manage.py demo on
```

That creates `registrar`, `investigator`, `trustee1`..`trustee5`, `centre-0` (offline, opens with the SMS code) and `centre-3` (online), and adds a **Demo** button next to **Sign in**. One tap picks a role and signs you in. Demo trustees also get a **Paste demo share** button and demo centres a **Paste demo credential** button, so you can run a whole release without copying keys around. Real accounts never see them. The password is shown to anyone who opens the site, so this is for demos only. When you're done:

```powershell
python manage.py demo off
```

That deletes those accounts and the buttons go away.

## How we meet the problem statement

| Requirement | How |
|---|---|
| Different papers, same difficulty (9 per topic, max 6 per setter) | `ghost.make_papers` balances expected marks at three ability levels; the worst gap across 500 papers is under half a mark |
| Release only at time T, 3 of 5 trustees | Shamir secret sharing. The server stores only hashes of the shares (`api.py`) |
| Offline release payload ≤ 200 bytes | 105-byte signed token (`ghost.release_token`, `unlock.py`) |
| Verifiable assignment | Merkle root over every sealed paper, checked by `unlock.py` and in the browser |
| Leak attribution with uncertainty | Question-set overlap, hidden per-centre text marks, mixed-leak detection, "can't be sure" groups |
| Which copy, which device | Every screen view and printout is a numbered copy with its own hidden marks and a visible watermark; the open log keeps time, device and address |
| Leaks before sealing | Setter check: a centre's paper holds at most 6 questions from any one setter, so a leak that is mostly one setter's work, and that no single paper explains, points before sealing |
| Tamper-evident record | Hash-chained audit log in the database; its head is published in `/api/state` and in Ed25519-signed checkpoints (`/api/checkpoint`) |

## Optional: Claude for messy leaks

Leaks often arrive as blurry photos, retyped paraphrases or translations. If `ANTHROPIC_API_KEY` is set, lines the local matcher can't place are sent to Claude (`claude-opus-5-5`) to be rewritten as plain English, then matched locally again. Without the key everything still works, just without that rescue.

- Only the unmatched leaked lines go out. The question bank, papers, keys and marks never leave the server.
- Claude's answer is treated as untrusted text: it is only a search string. It can't name a centre, and the invisible marks are always read from the original leak.
- Any error, timeout or refusal falls back to the local result. At most 50 lines of 500 characters per request.

```powershell
$env:ANTHROPIC_API_KEY = "paste-your-key-here"   # this terminal only; never commit it
```

## Tests

```powershell
python -m pytest -q
python pentest.py
python demo.py
```

`pentest.py` throws its attacks at the app as deployed. Every line should say HELD. `demo.py` runs the core (papers, sealing, release, leak tracing) end to end without a server and prints how well leaks are traced.

## What it can't do (yet)

- Three trustees working together could open early. `timelock.py` sketches the fix (a public time-lock beacon like drand), but it's a simulation and not wired in.
- Whoever holds `GP_STATE_KEY` and the database, or the admin's session at the moment of sealing, can read every paper.
- Until a trustee claims their key share, the server holds it (encrypted with `GP_STATE_KEY`).
- If the server clock is wrong, release can happen early.
- Nobody can stop a photo of an opened paper. Retyping strips the hidden marks; one retyped question still narrows it down to about 15 centres. A photo still shows the visible copy watermark.
- We trace a copy of the paper, not a person.
- Copy marks are added in the centre's browser, so someone with developer tools can take text without them. They still carry the centre's marks (added before sealing), and photos still show the watermark. The device id is what the browser reports, not proof of a person.

More in [THREAT_MODEL.md](THREAT_MODEL.md).

## License

MIT, see [LICENSE](LICENSE).
