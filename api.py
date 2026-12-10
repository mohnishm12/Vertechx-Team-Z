"""Ghost Paper API.
Production (default): real clock. Required: GP_STATE_DIR, GP_STATE_KEY (64 hex). First boot also needs GP_RELEASE_AT (epoch
seconds) and GP_PUBKEYS (json of holder public keys, see store.py). Restarts reload the same exam.
Demo (GP_DEMO=1): simulated clock and helper endpoints. Never expose a demo server to a network.
Env: GP_BANK=questions.csv (topic,setter,difficulty,text), GP_HOSTS=host1,host2
"""
import base64, collections, hashlib, hmac, json, math, os, random, secrets, time
from typing import Annotated
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ghost import *
from variants import apply_variant, combine_scores, decode_variant, mark_fit, normalise
import llm, store

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.getenv("GP_DEMO", "").strip() == "1"  # strip: cmd's `set X=1 && ...` keeps the trailing space
clock = [0]  # demo only
def _env(name):
    if not os.getenv(name): raise SystemExit(f"production needs {name} (or set GP_DEMO=1 for the laptop demo)")
    return os.environ[name]

STATE = None if DEMO else os.path.join(_env("GP_STATE_DIR"), "exam.state")
KEY = None if DEMO else _env("GP_STATE_KEY")

def ceremony():
    """First boot: build and seal everything, lock each secret to its holder, then forget the master and shares."""
    release_at = 1000 if DEMO else int(_env("GP_RELEASE_AT"))
    pubs = None
    if not DEMO:
        with open(_env("GP_PUBKEYS")) as f: pubs = json.load(f)
        if sorted(pubs) != sorted(store.HOLDERS): raise SystemExit(f"GP_PUBKEYS needs exactly: {store.HOLDERS}")
    rng = secrets.SystemRandom()  # seeds must not be guessable from the source
    bank = load_bank(os.environ["GP_BANK"]) if os.getenv("GP_BANK") else make_bank(rng.getrandbits(128))
    papers = make_papers(bank, rng.getrandbits(128)); texts = [q["text"] for q in bank]
    master = secrets.randbelow(P)
    shares = [y.to_bytes(32, "big") for _, y in shamir_split(master)]
    creds = [os.urandom(32) for _ in range(N_CENTRES)]
    vsecret = os.urandom(32)  # keys the per-centre invisible question marks
    sealed = [seal(master, c, c, [apply_variant(texts[i], c, vsecret) for i in papers[c]]) for c in range(N_CENTRES)]
    investigator = secrets.token_hex(24)
    state = dict(T=release_at, bank=bank, papers=papers, sealed=[s.hex() for s in sealed], vsecret=vsecret.hex(),
                 creds=[k.hex() for k in creds], pub=signer_pub(master).public_bytes_raw().hex(),
                 share_hashes=[hashlib.sha256(s).hexdigest() for s in shares], investigator=investigator)
    wallet = dict(shares=[s.hex() for s in shares], investigator=investigator) if DEMO else None
    if not DEMO:
        outbox = os.path.dirname(STATE)
        handout = {f"trustee{i + 1}": s.hex() for i, s in enumerate(shares)}
        handout["registrar"] = json.dumps(state["creds"]); handout["investigator"] = investigator
        for who, body in handout.items():
            with open(os.path.join(outbox, who + ".sealed"), "wb") as f: f.write(store.lock_to(pubs[who], body.encode()))
        store.save_state(STATE, KEY, state)
    return state, wallet

if STATE and os.path.exists(STATE): _s, wallet = store.load_state(STATE, KEY), None
else: _s, wallet = ceremony()

T = _s["T"]
def now(): return clock[0] if DEMO else int(time.time())
_rng = secrets.SystemRandom()
bank, papers = _s["bank"], _s["papers"]; texts = [q["text"] for q in bank]
sealed = [bytes.fromhex(x) for x in _s["sealed"]]
creds = [bytes.fromhex(x) for x in _s["creds"]]
_vsecret, _investigator = bytes.fromhex(_s["vsecret"]), _s["investigator"]
_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(_s["pub"]))
share_hashes = [bytes.fromhex(x) for x in _s["share_hashes"]]
del _s
leaves = [paper_hash(c, b) for c, b in enumerate(sealed)]; lv = merkle(leaves); root = lv[-1][0]  # commits to the sealed bytes
M = incidence(papers)
offline = set(random.Random(5).sample(range(N_CENTRES), N_CENTRES // 5))  # 20%, deterministic

class DiskLog(AuditLog):
    """Same hash chain, appended to disk in production so a restart keeps history."""
    def __init__(self, path):
        super().__init__(); self.path = None
        if path and os.path.exists(path):
            with open(path) as f:
                for line in f:
                    r = json.loads(line); super().add(r["event"])
                    if self.h.hex() != r["hash"]: raise SystemExit("audit log on disk has been altered")
        self.path = path
    def add(self, ev):
        super().add(ev)
        if self.path:
            with open(self.path, "a") as f: f.write(json.dumps(dict(event=ev, hash=self.h.hex())) + "\n")

submitted, log = {}, DiskLog(STATE and STATE + ".log")  # submitted: trustee -> share, only at/after T
released = [None]  # master, exists only after 3 valid shares
_denied = collections.Counter()
_hits = collections.defaultdict(collections.deque)

app = FastAPI(title="Ghost Paper", docs_url=None, redoc_url=None, openapi_url=None)  # no CORS: UI is same-origin
app.add_middleware(TrustedHostMiddleware, allowed_hosts=os.getenv("GP_HOSTS", "localhost,127.0.0.1").split(","))

@app.middleware("http")
async def limits(request: Request, call_next):
    if request.method == "POST":
        n = request.headers.get("content-length", "")
        if not n.isdigit() or int(n) > 200_000: return JSONResponse({"detail": "body too large"}, 413)
    # simple in-memory per-IP window (one worker only); use a proxy rate limit in real deployments
    if request.method == "GET" and request.url.path.startswith("/centre/"): return await _secure(request, call_next)
    q, t = _hits[request.client.host if request.client else "?"], time.monotonic()
    while q and t - q[0] > 60: q.popleft()
    if len(q) >= 300: return JSONResponse({"detail": "slow down"}, 429)
    q.append(t)
    return await _secure(request, call_next)

async def _secure(request, call_next):
    resp = await call_next(request)
    h = resp.headers
    h["X-Frame-Options"] = "DENY"; h["X-Content-Type-Options"] = "nosniff"; h["Referrer-Policy"] = "no-referrer"
    h["Cache-Control"] = "no-store"; h["Cross-Origin-Opener-Policy"] = "same-origin"; h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    # inline is needed by the one-file UI; nothing may load from or talk to any other origin
    h["Content-Security-Policy"] = ("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                                    "img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    return resp

def _centre(c):
    if not 0 <= c < N_CENTRES: raise HTTPException(404, "no such centre")

def _need_investigator(key):
    if not hmac.compare_digest(key.encode(), _investigator.encode()): raise HTTPException(401, "investigator key required")

def _demo():
    if not DEMO: raise HTTPException(404, "demo control disabled")

class Clock(BaseModel): now: int
class Share(BaseModel): share_hex: str = Field(max_length=64)
class Open(BaseModel): token_hex: str = Field(max_length=400); cred_hex: str = Field(max_length=64)
class Leak(BaseModel): items: list[Annotated[str, Field(max_length=2000)]] = Field(max_length=200)

@app.get("/state")
def state():
    return dict(centres=N_CENTRES, papers=len(papers), questions=len(bank), merkle_root=root.hex(), release_time=T,
                clock=now(), approvals=sorted(submitted), released=released[0] is not None, audit_len=len(log.e), audit_head=log.h.hex(),
                pubkey_hex=_pub.public_bytes_raw().hex(), demo=DEMO)

@app.post("/trustee/{i}/approve")
def approve(i: int, b: Share):
    if not 1 <= i <= 5: raise HTTPException(404, "trustee 1..5")
    if now() < T: raise HTTPException(403, "before release time")
    try: raw = bytes.fromhex(b.share_hex)
    except ValueError: raise HTTPException(401, "bad share")
    if not hmac.compare_digest(hashlib.sha256(raw).digest(), share_hashes[i - 1]): raise HTTPException(401, "bad share")
    if i not in submitted and released[0] is None:
        submitted[i] = raw; log.add({"e": "approve", "t": i, "clock": now()})
    return dict(approvals=sorted(submitted))

@app.post("/release")
def release():
    if released[0] is None:
        if len(submitted) < 3: raise HTTPException(403, f"need 3 approvals, have {len(submitted)}")
        released[0] = shamir_join([(i, int.from_bytes(submitted[i], "big")) for i in sorted(submitted)[:3]])
        log.add({"e": "release", "clock": now()})
    return dict(released=True)

@app.get("/centre/{c}/proof")
def centre_proof(c: int):
    _centre(c)
    return dict(centre=c, bundle_hash=leaves[c].hex(), root=root.hex(), proof=[dict(sibling=s.hex(), right=bool(r)) for s, r in proof(lv, c)])

@app.get("/centre/{c}/bundle")
def centre_bundle(c: int):
    """What a centre downloads days ahead: useless without the release token AND its own credential."""
    _centre(c)
    return dict(centre=c, sealed_hex=sealed[c].hex(), pubkey_hex=_pub.public_bytes_raw().hex(),
                proof=[dict(sibling=s.hex(), right=bool(r)) for s, r in proof(lv, c)])

@app.get("/centre/{c}/token")
def centre_token(c: int):
    _centre(c)
    if released[0] is None: raise HTTPException(403, "not released")
    tok = release_token(released[0], c, c, T, creds[c])  # public by design (SMS): key inside is masked per centre
    return dict(centre=c, token_hex=tok.hex(), bytes=len(tok), sms=base64.b64encode(tok).decode())

@app.post("/centre/{c}/open")
def centre_open(c: int, b: Open):
    _demo(); _centre(c)  # real centres use unlock.py: their secret must never cross the network
    try:
        cred = bytes.fromhex(b.cred_hex)
        if len(cred) != 32: raise ValueError("credential length")
        p = open_token(bytes.fromhex(b.token_hex), _pub, sealed[c], now(), cred, c)
    except Exception:  # early, forged, wrong cred, bad hex: all look identical to the caller
        _denied[c] += 1
        if _denied[c] <= 5: log.add({"e": "open_denied", "c": c})  # capped so floods cannot grow the log
        raise HTTPException(403, "open refused")
    log.add({"e": "open", "c": c}); return dict(ok=True, centre=c, question_count=len(p), preview=p[:3])

@app.get("/centres")
def centres():
    return [dict(id=c, offline=c in offline) for c in range(N_CENTRES)]

@app.post("/leak")
def leak(b: Leak, x_investigator_key: str = Header("")):
    _need_investigator(x_investigator_key)
    matched, misses, marks = set(), [], []
    for raw in (x[:500] for x in b.items):
        ids, _ = match_items(texts, [normalise(raw)])
        if ids: matched.add(ids[0]); marks.append((raw, ids[0]))
        else: misses.append(raw)
    fixed, fab, rescued = llm.clean(misses), 0, 0  # Claude only rewrites lines we couldn't match; {} when off or failing
    for i, raw in enumerate(misses):
        ids = match_items(texts, [normalise(fixed[i])])[0] if i in fixed else []
        if ids: matched.add(ids[0]); marks.append((raw, ids[0])); rescued += 1  # marks still read from the raw text
        else: fab += 1
    ids = sorted(matched); a = attribute(M, ids, k=N_CENTRES)
    post = dict(a["top"])
    def fits(centre):  # forged or damaged marks must not accuse anyone
        got = [mark_fit(raw, _vsecret, centre, texts[q]) for raw, q in marks]
        right, seen = sum(g for g, _ in got), sum(n for _, n in got)
        return seen >= 8 and right >= 0.9 * seen
    if a["ambiguous"] and len(a["cover"]) == 1 and any(fits(c) for c in a["ambiguous"]):  # break ties with the marks
        score = dict.fromkeys(a["ambiguous"], 0.0)
        for raw, q in marks:
            for c, ll in decode_variant(raw, _vsecret, a["ambiguous"], question=texts[q]).items(): score[c] += ll
        post = combine_scores(post, score)
    ranked = sorted(post.items(), key=lambda x: -x[1])
    ent = -sum(p * math.log2(p) for _, p in ranked if p > 0)
    return dict(matched_ids=ids, fabricated=fab, top=[dict(centre=c, posterior=p) for c, p in ranked[:5]],
                ambiguous=[c for c, p in ranked if p >= 0.1 * ranked[0][1]] if ranked else [], cover=a["cover"],
                entropy_bits=ent, confidence=ranked[0][1] if ranked else 0.0, claude=llm.enabled(), rescued_by_claude=rescued)

@app.get("/audit")
def audit(offset: int = -1, x_investigator_key: str = Header("")):
    _need_investigator(x_investigator_key)
    start = max(0, len(log.e) - 100) if offset < 0 else offset
    return dict(valid=log.verify(), head=log.h.hex(), total=len(log.e), offset=start,
                milestones=[ev for ev, _ in log.e if ev["e"] in ("approve", "release")],
                entries=[dict(event=ev, hash=h.hex()) for ev, h in log.e[start:start + 100]])

@app.get("/")
def ui(): return FileResponse(os.path.join(HERE, "ui.html"))

@app.get("/fairness")
def fairness():
    sc = irt_scores(bank, papers)
    return [dict(theta=t, min=float(sc[:, i].min()), max=float(sc[:, i].max())) for i, t in enumerate((-1, 0, 1))]

# ---------- demo-only helpers (404 unless GP_DEMO=1) ----------
@app.post("/clock")
def set_clock(b: Clock):
    _demo(); clock[0] = b.now; return dict(clock=clock[0])

@app.get("/demo/secrets/{c}")
def demo_secrets(c: int):
    _demo(); _centre(c); return dict(**wallet, cred_hex=creds[c].hex())

@app.post("/demo/reset")
def demo_reset():
    _demo(); clock[0] = 0; submitted.clear(); released[0] = None; _denied.clear(); log.add({"e": "demo_reset"}); return dict(ok=True)

@app.get("/demo/leak/{kind}")
def demo_leak(kind: str):
    """Fake a leak so judges can try the detective: one | partial | mixed."""
    _demo()
    a, b = _rng.sample(range(N_CENTRES), 2)
    copy = lambda c, n: [apply_variant(texts[i], c, _vsecret) for i in _rng.sample(papers[c], n)]
    if kind == "one": return dict(truth=[a], items=copy(a, 1))
    if kind == "partial":
        items = copy(a, 5)
        w = items[0].split(); w[1] = "smudged"; items[0] = " ".join(w)
        return dict(truth=[a], items=items + ["this question was invented by a trickster"])
    if kind == "mixed": return dict(truth=sorted([a, b]), items=copy(a, 6) + copy(b, 6))
    raise HTTPException(404, "kind: one | partial | mixed")
