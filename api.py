"""Ghost Paper API: logins per person, shared state in a database, so it runs on one laptop or many serverless instances.

Settings (env):
  GP_STATE_KEY   64 hex. Encrypts the exam and shares at rest, signs sessions. Required except in a local demo.
  DATABASE_URL   Postgres (e.g. Neon on Vercel). Without it: SQLite at GP_DB (default in-memory).
  GP_DEMO=1      Simulated clock, demo logins, demo helpers. Never use for a real exam.
  Production first boot also needs GP_RELEASE_AT (epoch seconds) and GP_PUBKEYS (json of holder public keys) and
  GP_OUTBOX (folder for the locked hand-out files); accounts are created with `python manage.py`.
  Optional: GP_BANK=questions.csv, GP_HOSTS=host1,host2, ANTHROPIC_API_KEY (Claude leak cleanup).
"""
import base64, collections, re, hashlib, hmac, json, math, os, random, secrets, time, zlib
from typing import Annotated
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ghost import *
from variants import apply_variant, combine_scores, decode_variant, mark_fit, normalise
import auth, db, llm, store

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.getenv("GP_DEMO", "").strip() == "1"  # strip: cmd's `set X=1 && ...` keeps the trailing space
DEMO_PASSWORD = "ghost-demo-2026"
def _env(name):
    if not os.getenv(name): raise SystemExit(f"production needs {name} (or set GP_DEMO=1 for the laptop demo)")
    return os.environ[name]

try: KEY = bytes.fromhex(os.getenv("GP_STATE_KEY") or (os.urandom(32).hex() if DEMO else _env("GP_STATE_KEY")))
except ValueError: KEY = b""
if len(KEY) != 32: raise SystemExit("GP_STATE_KEY must be 64 hex characters")
auth.set_key(KEY)
_aead = AESGCM(KEY)
def _enc(b: bytes, ad: bytes): n = os.urandom(12); return n + _aead.encrypt(n, b, ad)
def _dec(b: bytes, ad: bytes): return _aead.decrypt(b[:12], b[12:], ad)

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
    state = dict(T=release_at, bank=bank, papers=papers, sealed=[base64.b64encode(s).decode() for s in sealed], vsecret=vsecret.hex(),
                 creds=[k.hex() for k in creds], pub=signer_pub(master).public_bytes_raw().hex(),
                 share_hashes=[hashlib.sha256(s).hexdigest() for s in shares], investigator=investigator)
    if DEMO: state["wallet"] = [s.hex() for s in shares]  # demo only: trustees can fetch their own share after login
    else:
        handout = {f"trustee{i + 1}": s.hex() for i, s in enumerate(shares)}
        handout["registrar"] = json.dumps(state["creds"]); handout["investigator"] = investigator
        out = _env("GP_OUTBOX"); os.makedirs(out, exist_ok=True)
        for who, body in handout.items():
            with open(os.path.join(out, who + ".sealed"), "wb") as f: f.write(store.lock_to(pubs[who], body.encode()))
    return state

def _load_exam():
    """Every instance must serve the SAME exam: the first one to finish the ceremony wins, the rest load its copy."""
    db.init()
    stored = db.read("SELECT v FROM meta WHERE k='exam'")
    if not stored:
        blob = base64.b64encode(_enc(zlib.compress(json.dumps(ceremony()).encode(), 6), b"exam")).decode()
        stored = [(db.put_once("exam", blob),)]
    return json.loads(zlib.decompress(_dec(base64.b64decode(stored[0][0]), b"exam")))

_s = _load_exam()
T = _s["T"]
bank, papers = _s["bank"], _s["papers"]; texts = [q["text"] for q in bank]
sealed = [base64.b64decode(x) for x in _s["sealed"]]
creds = [bytes.fromhex(x) for x in _s["creds"]]
_vsecret, _investigator = bytes.fromhex(_s["vsecret"]), _s["investigator"]
_pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(_s["pub"]))
share_hashes = [bytes.fromhex(x) for x in _s["share_hashes"]]
_wallet = _s.get("wallet")
del _s
leaves = [paper_hash(c, b) for c, b in enumerate(sealed)]; lv = merkle(leaves); root = lv[-1][0]  # commits to the sealed bytes
M = incidence(papers)
offline = set(random.Random(5).sample(range(N_CENTRES), N_CENTRES // 5))  # 20%, deterministic

def _seed_demo_users():
    if not DEMO: return
    with db.tx() as t:
        have = {r[0] for r in t.all("SELECT username FROM users")}
        for u in DEMO_USERS:
            if u not in have: auth.add_user(u, DEMO_PASSWORD, t=t)
DEMO_USERS = ["admin"] + [f"trustee{i}" for i in range(1, 6)] + ["registrar", "investigator", "centre-7", "centre-42"]
_seed_demo_users()

# ---------- shared runtime state (all in the DB, so every instance agrees) ----------
def now(): return db.get("clock", 0) if DEMO else int(time.time())

class DBLog:
    """Same hash chain as ghost.AuditLog, stored in the DB. Appends are serialised by the DB transaction."""
    def add(self, ev, t=None):
        if t is None:
            with db.tx() as tt: return self.add(ev, tt)
        last = t.one("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")
        seq, prev = (last[0] + 1, bytes.fromhex(last[1])) if last else (1, b"\0" * 32)
        h = H(prev + json.dumps(ev, sort_keys=True).encode())
        t.run("INSERT INTO audit (seq, event, hash) VALUES (?, ?, ?)", seq, json.dumps(ev), h.hex())
    @property
    def e(self): return [(json.loads(ev), bytes.fromhex(h)) for ev, h in db.read("SELECT event, hash FROM audit ORDER BY seq")]
    @property
    def h(self):
        r = db.read("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1"); return bytes.fromhex(r[0][0]) if r else b"\0" * 32
    def count(self): return db.read("SELECT COUNT(*) FROM audit")[0][0]
    def verify(self, head=None, length=None, entries=None):
        e, h = entries if entries is not None else self.e, b"\0" * 32
        for ev, hh in e:
            h = H(h + json.dumps(ev, sort_keys=True).encode())
            if h != hh: return False
        if length is not None:
            return len(e) >= length and (e[length - 1][1] if length else b"") == (head if length else b"")
        return True
log = DBLog()

def approvals():
    return {i: _dec(bytes.fromhex(s), b"share%d" % i) for i, s in db.read("SELECT trustee, share FROM approvals ORDER BY trustee")}

def master():
    """Rebuilt from 3 stored shares on demand; nothing secret is kept in memory between requests."""
    a = approvals()
    if not db.get("released", False) or len(a) < 3: return None
    return shamir_join([(i, int.from_bytes(a[i], "big")) for i in sorted(a)[:3]])

# ---------- app, limits, headers ----------
_hits = collections.defaultdict(collections.deque)
app = FastAPI(title="Ghost Paper", docs_url=None, redoc_url=None, openapi_url=None)  # no CORS: UI is same-origin
app.add_middleware(TrustedHostMiddleware, allowed_hosts=os.getenv("GP_HOSTS", "localhost,127.0.0.1").split(","))

def _ip(request):  # x-real-ip is only trusted behind Vercel's proxy
    return (os.getenv("VERCEL") and request.headers.get("x-real-ip")) or (request.client.host if request.client else "?")

@app.middleware("http")
async def limits(request: Request, call_next):
    if request.method == "POST":
        n = request.headers.get("content-length", "")
        if not n.isdigit() or int(n) > 200_000: return JSONResponse({"detail": "body too large"}, 413)
        if request.headers.get("x-gp") != "1" and not request.headers.get("x-investigator-key"):
            return JSONResponse({"detail": "missing X-GP header"}, 403)  # CSRF guard: forms and other sites can't set it
    if not (request.method == "GET" and re.fullmatch(r"/centre/\d+/(proof|bundle)", request.url.path)):  # 500 centres may share one NAT address
        # per-instance window; on Vercel add a Firewall rate-limit rule in front for a global limit
        ip = _ip(request)
        q, t = _hits[ip], time.monotonic()
        while q and t - q[0] > 60: q.popleft()
        if len(q) >= 300: return JSONResponse({"detail": "slow down"}, 429)
        q.append(t)
    resp = await call_next(request)
    h = resp.headers
    h["X-Frame-Options"] = "DENY"; h["X-Content-Type-Options"] = "nosniff"; h["Referrer-Policy"] = "no-referrer"
    h["Cache-Control"] = "no-store"; h["Cross-Origin-Opener-Policy"] = "same-origin"; h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    h["Strict-Transport-Security"] = "max-age=31536000"
    # inline is needed by the one-file UI; nothing may load from or talk to any other origin
    h["Content-Security-Policy"] = ("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                                    "img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    return resp

def _centre(c):
    if not 0 <= c < N_CENTRES: raise HTTPException(404, "no such centre")

def _demo():
    if not DEMO: raise HTTPException(404, "demo control disabled")

def _investigator_ok(request: Request, key: str):
    if key and hmac.compare_digest(key.encode(), _investigator.encode()): return
    auth.need(request, "investigator")

def _cookie(resp: Response, value: str, request: Request):
    resp.set_cookie(auth.COOKIE, value, max_age=auth.TTL, httponly=True, samesite="strict", path="/",
                    secure=request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https")

class Clock(BaseModel): now: int = Field(ge=0, le=2**32 - 1)
class Share(BaseModel): share_hex: str = Field(max_length=64)
class Login(BaseModel): username: str = Field(max_length=32); password: str = Field(max_length=200)
class Pw(BaseModel): old: str = Field(max_length=200); new: str = Field(max_length=200)
class Leak(BaseModel): items: list[Annotated[str, Field(max_length=2000)]] = Field(max_length=200)

# ---------- public ----------
@app.get("/api/state")
@app.get("/state")
def state():
    a = sorted(approvals())
    return dict(centres=N_CENTRES, papers=len(papers), questions=len(bank), merkle_root=root.hex(), release_time=T,
                clock=now(), approvals=a, released=bool(db.get("released", False)), audit_len=log.count(), audit_head=log.h.hex(),
                pubkey_hex=_pub.public_bytes_raw().hex(), demo=DEMO, claude=llm.enabled())

@app.get("/flow")
def flow():
    opened = db.read("SELECT COUNT(*) FROM opened")[0][0]
    leaks = db.read("SELECT COUNT(*) FROM audit WHERE event LIKE ?", '%"leak"%')[0][0]
    return dict(bank=len(bank), setters=len({q["setter"] for q in bank}), papers=len(papers), sealed=len(sealed),
                offline=len(offline), approvals=len(approvals()), released=bool(db.get("released", False)), opened=opened, leaks_traced=leaks)

@app.get("/centres")
def centres(): return [dict(id=c, offline=c in offline) for c in range(N_CENTRES)]

@app.get("/fairness")
def fairness():
    sc = irt_scores(bank, papers)
    return [dict(theta=t, min=float(sc[:, i].min()), max=float(sc[:, i].max())) for i, t in enumerate((-1, 0, 1))]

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
    m = master()
    if m is None: raise HTTPException(403, "not released")
    tok = release_token(m, c, c, T, creds[c])  # public by design (SMS): key inside is masked per centre
    return dict(centre=c, token_hex=tok.hex(), bytes=len(tok), sms=base64.b64encode(tok).decode())

@app.get("/")
def ui(): return FileResponse(os.path.join(HERE, "ui.html"))

# ---------- auth ----------
@app.post("/auth/login")
def login(b: Login, request: Request, response: Response):
    if DEMO:  # demo: any centre-N account exists on first use, with the demo password
        try:
            role, _ = auth.role_of(b.username.strip().lower())
            if role == "centre" and not db.read("SELECT 1 FROM users WHERE username=?", b.username.strip().lower()):
                auth.add_user(b.username.strip().lower(), DEMO_PASSWORD)
        except ValueError: pass
    user, tok = auth.login(b.username, b.password, _ip(request))
    _cookie(response, tok, request)
    return user

@app.post("/auth/logout")
def logout(request: Request, response: Response):
    u = auth.current(request)
    if u and not DEMO: auth.bump(u["username"])  # kills stolen copies; demo accounts are shared so skip there
    response.delete_cookie(auth.COOKIE, path="/"); return dict(ok=True)

@app.get("/auth/me")
def me(request: Request): return auth.need(request, temp_ok=True)

@app.post("/auth/password")
def password(b: Pw, request: Request, response: Response):
    u = auth.need(request, temp_ok=True)
    if DEMO: raise HTTPException(403, "demo accounts keep the demo password")  # shared by every visitor
    _cookie(response, auth.change_password(u["username"], b.old, b.new), request); return dict(ok=True)

@app.get("/auth/demo-accounts")
def demo_accounts():
    _demo()
    return [dict(username=u, role=auth.role_of(u)[0], password=DEMO_PASSWORD) for u in DEMO_USERS]

# ---------- trustee ----------
@app.post("/trustee/approve")
def approve(b: Share, request: Request):
    i = int(auth.need(request, "trustee")["username"][-1])
    if now() < T: raise HTTPException(403, "before release time")
    try: raw = bytes.fromhex(b.share_hex)
    except ValueError: raise HTTPException(401, "bad share")
    if not hmac.compare_digest(hashlib.sha256(raw).digest(), share_hashes[i - 1]): raise HTTPException(401, "bad share")
    at = now()  # read before the transaction: nested transactions would deadlock
    with db.tx() as t:
        have = {r[0] for r in t.all("SELECT trustee FROM approvals")}
        released = t.one("SELECT v FROM meta WHERE k='released'")
        if i not in have and not (released and json.loads(released[0])):
            t.run("INSERT INTO approvals (trustee, share, at) VALUES (?, ?, ?)", i, _enc(raw, b"share%d" % i).hex(), at)
            log.add({"e": "approve", "t": i, "clock": at}, t); have.add(i)
            if len(have) >= 3: db.put("released", True, t); log.add({"e": "release", "clock": at}, t)
    return dict(approvals=sorted(have))

@app.post("/release")
def release():
    if not db.get("released", False): raise HTTPException(403, f"need 3 approvals, have {len(approvals())}")
    return dict(released=True)

@app.get("/trustee/demo-share")
def demo_share(request: Request):
    _demo(); i = int(auth.need(request, "trustee")["username"][-1]); return dict(share_hex=_wallet[i - 1])

# ---------- registrar ----------
@app.get("/registrar/credential/{c}")
def registrar_credential(c: int, request: Request):
    u = auth.need(request, "registrar"); _centre(c)
    log.add({"e": "credential_viewed", "c": c, "by": u["username"]})
    return dict(centre=c, cred_hex=creds[c].hex())

# ---------- centre ----------
@app.get("/centre/me")
def centre_me(request: Request):
    c = auth.need(request, "centre")["centre"]
    return dict(centre=c, offline=c in offline, released=bool(db.get("released", False)))

@app.get("/centre/me/credential")
def centre_me_cred(request: Request):
    _demo(); c = auth.need(request, "centre")["centre"]; return dict(cred_hex=creds[c].hex())

@app.post("/centre/me/opened")
def centre_opened(request: Request):
    c = auth.need(request, "centre")["centre"]
    if not db.get("released", False): raise HTTPException(403, "not released")
    at = now()
    with db.tx() as t:
        if not t.one("SELECT 1 FROM opened WHERE centre=?", c):
            t.run("INSERT INTO opened (centre, at) VALUES (?, ?)", c, at); log.add({"e": "open", "c": c}, t)
    return dict(ok=True)

# ---------- investigator ----------
@app.post("/leak")
def leak(b: Leak, request: Request, x_investigator_key: str = Header("")):
    _investigator_ok(request, x_investigator_key)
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
    if ranked: log.add({"e": "leak", "top": ranked[0][0], "items": len(b.items)})
    return dict(matched_ids=ids, fabricated=fab, top=[dict(centre=c, posterior=p) for c, p in ranked[:5]],
                ambiguous=[c for c, p in ranked if p >= 0.1 * ranked[0][1]] if ranked else [], cover=a["cover"],
                entropy_bits=ent, confidence=ranked[0][1] if ranked else 0.0, claude=llm.enabled(), rescued_by_claude=rescued)

@app.get("/audit")
def audit(request: Request, offset: int = -1, x_investigator_key: str = Header("")):
    try: _investigator_ok(request, x_investigator_key)
    except HTTPException: auth.need(request, "investigator", "admin")
    e = log.e
    start = max(0, len(e) - 100) if offset < 0 else offset
    return dict(valid=log.verify(entries=e), head=(e[-1][1] if e else b"\0" * 32).hex(), total=len(e), offset=start,
                milestones=[ev for ev, _ in e if ev["e"] in ("approve", "release")],
                entries=[dict(event=ev, hash=h.hex()) for ev, h in e[start:start + 100]])

@app.get("/demo/leak/{kind}")
def demo_leak(kind: str, request: Request):
    """Fake a leak so judges can try the detective: one | partial | mixed."""
    _demo(); auth.need(request, "investigator", "admin")
    rng = secrets.SystemRandom(); a, b = rng.sample(range(N_CENTRES), 2)
    copy = lambda c, n: [apply_variant(texts[i], c, _vsecret) for i in rng.sample(papers[c], n)]
    if kind == "one": return dict(truth=[a], items=copy(a, 1))
    if kind == "partial":
        items = copy(a, 5)
        w = items[0].split(); w[1] = "smudged"; items[0] = " ".join(w)
        return dict(truth=[a], items=items + ["this question was invented by a trickster"])
    if kind == "mixed": return dict(truth=sorted([a, b]), items=copy(a, 6) + copy(b, 6))
    raise HTTPException(404, "kind: one | partial | mixed")

# ---------- admin ----------
@app.get("/admin/users")
def admin_users(request: Request):
    auth.need(request, "admin")
    return [dict(username=u, role=r, centre=c, last_login=l) for u, r, c, l in
            db.read("SELECT username, role, centre, last_login FROM users ORDER BY role, username")]

@app.post("/clock")
def set_clock(b: Clock, request: Request):
    _demo(); auth.need(request, "admin"); db.put("clock", b.now); return dict(clock=b.now)

@app.post("/demo/reset")
def demo_reset(request: Request):
    _demo(); auth.need(request, "admin")
    with db.tx() as t:
        t.run("DELETE FROM approvals"); t.run("DELETE FROM opened")
        db.put("clock", 0, t); db.put("released", False, t); log.add({"e": "demo_reset"}, t)
    return dict(ok=True)
