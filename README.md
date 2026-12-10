# Ghost Paper

**Team Z · ASTRA 2026 · VertechX14**

Exam papers leak. Usually nobody finds out where from. We built Ghost Paper to fix both halves of that.

- Every one of 500 centres gets its own 90-question paper, built from a bank of 3,000 questions, and all papers are equally hard.
- Papers stay sealed until exam time, and even then they only open when 3 of 5 trustees agree.
- Centres with no internet still open their paper: the unlock code is 105 bytes and fits in one SMS.
- Anyone can check their paper was not swapped.
- If questions leak, we trace them back to the centre they came from, and we say how sure we are.

Backend is Python (FastAPI + `cryptography`). The frontend is a single HTML file, no build step.

## Quick start

```powershell
pip install -r requirements.txt
$env:GP_DEMO="1"; python -m uvicorn api:app --port 8000
```

On cmd: `set GP_DEMO=1&& python -m uvicorn api:app --port 8000`

Open http://localhost:8000.

Demo mode lets one person play every role (trustees, centres, investigator), so it hands out keys it never would in real use. Keep it on your laptop.

## Demo walkthrough (about 3 minutes)

1. Press **Trustee 1** while the clock says *Before exam*. Refused: it's not exam time yet.
2. Switch to **Exam time**, press **Trustee 1** and **Trustee 2**, then **Release papers**. Refused: needs 3.
3. Press **Trustee 3**, then **Release papers**. The lock opens.
4. Click any square on the map, then **Unlock this centre**. It opens a 90-question paper with a 105-byte code. Amber squares are offline centres that get the code by SMS.
5. **Try a stolen code** and **Try a fake code**: both blocked.
6. **Check it wasn't swapped**: your own browser recomputes the fingerprint, so you don't have to trust our server.
7. Load each of the three fake leaks and press **Find the source**. It names the centre (or both centres for a mixed leak) and ignores made-up questions.

Press **Start over** in the top bar to reset.

## How we meet the problem statement

| Requirement | How |
|---|---|
| Different papers, same difficulty (9 per topic, max 6 per setter) | `ghost.make_papers` balances expected marks at three ability levels; the worst gap across 500 papers is under half a mark |
| Release only at time T, 3 of 5 trustees | Shamir secret sharing. The server stores only hashes of the shares (`api.py`) |
| Offline release payload ≤ 200 bytes | 105-byte signed token (`ghost.release_token`, `unlock.py`) |
| Verifiable assignment | Merkle root over every sealed paper, checked by `unlock.py` and in the browser |
| Leak attribution with uncertainty | Question-set overlap, hidden per-centre text marks, mixed-leak detection, "can't be sure" groups |
| Tamper-evident record | Hash-chained audit log saved to disk; its head is published in `/state` |

## Running it for real

1. Each trustee (`trustee1`..`trustee5`), the `registrar` and the `investigator` runs `python store.py keygen <name>` on their own machine and sends us the public key it prints.
2. Put those keys in `pubkeys.json`. On an offline machine, start the server with `GP_STATE_DIR`, `GP_STATE_KEY` (64 hex chars), `GP_RELEASE_AT` (unix time), `GP_PUBKEYS`, and optionally `GP_BANK=questions.csv` (columns `topic,setter,difficulty,text`).
3. First boot writes one locked file per person (`trustee1.sealed`, ...). Each person opens theirs with `python store.py open <name>.key <name>.sealed`.
4. Publish the Merkle root from `/state` somewhere outside the server (a printed notice works).
5. Centres download `/centre/<n>/bundle` ahead of time. On exam day: `python unlock.py bundle.json "<SMS>" credential.txt <root>`.

The server won't start if any of the required settings is missing.

### Optional: Claude for messy leaks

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

`pentest.py` throws 24 attacks at production mode. Every line should say HELD.

## What it can't do (yet)

- Three trustees working together could open early. `timelock.py` sketches the fix (a public time-lock beacon like drand), but it's a simulation and not wired in.
- Whoever runs first-boot setup, or holds `GP_STATE_KEY`, can read every paper.
- If the server clock is wrong, release can happen early.
- Nobody can stop a photo of an opened paper. Retyping strips the hidden marks; one retyped question still narrows it down to about 15 centres.
- We trace a copy of the paper, not a person.

More in [THREAT_MODEL.md](THREAT_MODEL.md).

## License

MIT, see [LICENSE](LICENSE).
