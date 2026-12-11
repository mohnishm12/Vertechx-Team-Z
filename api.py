"""Ghost Paper API (production). Contract: API.md. State lives in the database so any number of instances agree.

Settings (env):
  GP_STATE_KEY       64 hex, required. Encrypts the exam and key shares at rest, signs sessions.
  GP_ADMIN_PASSWORD  first boot only: creates `admin` with this temporary password (must change at first sign-in).
  DATABASE_URL       Postgres (e.g. Neon on Vercel). Without it: SQLite at GP_DB (default in-memory).
  Optional: GP_HOSTS=host1,*.example.com, ANTHROPIC_API_KEY (Claude cleanup of messy leak lines).
"""
import base64, collections, hashlib, hmac, json, math, os, random, re, secrets, tempfile, time, zlib
from typing import Annotated
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from ghost import *
import jee_bank
from variants import apply_variant, combine_scores, apply_copy, copy_fit, copy_plan, decode_variant, mark_fit, normalise, order_signature
import auth, db, llm

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
try: KEY = bytes.fromhex(os.getenv("GP_STATE_KEY", ""))
except ValueError: KEY = b""
if len(KEY) != 32: raise SystemExit("GP_STATE_KEY must be set to 64 hex characters")
auth.set_key(KEY)
_aead = AESGCM(KEY)
def _enc(b: bytes, ad: bytes): n = os.urandom(12); return n + _aead.encrypt(n, b, ad)
def _dec(b: bytes, ad: bytes): return _aead.decrypt(b[:12], b[12:], ad)
# transparency log key: stable for the deployment (derived from the state key) so anyone can pin its public half
# ponytail: derived by default; set GP_LOG_SIGNING_KEY (64 hex) so whoever holds the state key can't also forge checkpoints
_logkey = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(os.getenv("GP_LOG_SIGNING_KEY", "")) or hashlib.sha256(b"gp-log-signing|" + KEY).digest())
LOG_PUB = _logkey.public_key().public_bytes_raw().hex()
def _signed(message: str): return dict(log_pub=LOG_PUB, sig=_logkey.sign(message.encode()).hex(), message=message)

db.init()
if os.getenv("GP_ADMIN_PASSWORD"):
    with db.tx() as _t:  # check and create under the writer lock: two cold starts can't overwrite a changed password
        if not _t.one("SELECT 1 FROM users WHERE username='admin'"): auth.add_user("admin", os.environ["GP_ADMIN_PASSWORD"], must_change=True, t=_t)
offline = set(random.Random(5).sample(range(N_CENTRES), N_CENTRES // 5))  # 20%, deterministic

def now(): return int(time.time())

# ---------- the exam: sealed once by the admin, loaded lazily by every instance ----------
def ceremony(release_at, bank):
    """Build and seal everything. The master key is never stored; trustee shares wait (encrypted) to be claimed once."""
    rng = secrets.SystemRandom()  # seeds must not be guessable from the source
    papers = make_papers(bank, rng.getrandbits(128)); texts = [q["text"] for q in bank]
    master = secrets.randbelow(P)
    shares = [y.to_bytes(32, "big") for _, y in shamir_split(master)]
    vsecret = os.urandom(32)  # keys the per-centre invisible question marks
    creds = [os.urandom(32) for _ in range(N_CENTRES)]
    sealed = [seal(master, c, c, [apply_variant(texts[i], c, vsecret) for i in papers[c]]) for c in range(N_CENTRES)]
    exam = dict(T=release_at, bank=bank, papers=papers, sealed=[base64.b64encode(s).decode() for s in sealed], vsecret=vsecret.hex(),
                creds=[k.hex() for k in creds], pub=signer_pub(master).public_bytes_raw().hex(),
                share_hashes=[hashlib.sha256(s).hexdigest() for s in shares])
    return exam, shares

class Exam:
    def __init__(self, s):
        self.T, self.bank, self.papers = s["T"], s["bank"], s["papers"]; self.texts = [q["text"] for q in self.bank]
        self.sealed = [base64.b64decode(x) for x in s["sealed"]]
        self.creds = [bytes.fromhex(x) for x in s["creds"]]
        self.vsecret = bytes.fromhex(s["vsecret"])
        self.pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(s["pub"]))
        self.share_hashes = [bytes.fromhex(x) for x in s["share_hashes"]]
        self.leaves = [paper_hash(c, b) for c, b in enumerate(self.sealed)]; self.lv = merkle(self.leaves); self.root = self.lv[-1][0]
        self.M = incidence(self.papers)

_cache = {"id": None, "exam": None}
def exam(required=True):
    """The current exam, reloaded when another instance seals or archives one. None (or 404) while in setup."""
    eid = db.get("exam_id")
    if eid != _cache["id"]:
        blob = db.get("exam") if eid else None
        _cache.update(id=eid, exam=Exam(json.loads(zlib.decompress(_dec(base64.b64decode(blob), b"exam:" + eid.encode())))) if blob else None)
    if required and not _cache["exam"]: raise HTTPException(404, "no exam sealed yet")
    return _cache["exam"]

def released(): return bool(db.get("released", False))
def phase(): return "setup" if not exam(False) else "released" if released() else "sealed"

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
    """Rebuilt from 3 approved shares on demand; nothing secret is kept in memory between requests."""
    a = approvals()
    if not released() or len(a) < 3: return None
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
        n, cap = request.headers.get("content-length", ""), 2_000_000 if request.url.path in ("/admin/exam", "/registrar/bank") else 200_000
        if not n.isdigit() or int(n) > cap: return JSONResponse({"detail": "body too large"}, 413)
        if request.headers.get("x-gp") != "1": return JSONResponse({"detail": "missing X-GP header"}, 403)  # CSRF guard
    if not (request.method == "GET" and re.fullmatch(r"/(centre/\d+/(proof|bundle)|static/.*)", request.url.path)):
        # per-instance window (500 centres may share one NAT address, so downloads are exempt); add a Vercel Firewall rule for a global limit
        q, t = _hits[_ip(request)], time.monotonic()
        while q and t - q[0] > 60: q.popleft()
        if len(q) >= 300: return JSONResponse({"detail": "slow down"}, 429)
        q.append(t)
    resp = await call_next(request)
    h = resp.headers
    h["X-Frame-Options"] = "DENY"; h["X-Content-Type-Options"] = "nosniff"; h["Referrer-Policy"] = "no-referrer"
    h["Cross-Origin-Opener-Policy"] = "same-origin"; h["Cross-Origin-Resource-Policy"] = "same-origin"
    h["Cache-Control"] = "public, max-age=86400" if request.url.path.startswith("/static/") else "no-store"
    h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    h["Strict-Transport-Security"] = "max-age=31536000"
    # inline is needed by the one-file UI; nothing may load from or talk to any other origin
    h["Content-Security-Policy"] = ("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                                    "font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    return resp

def _centre(c):
    if not 0 <= c < N_CENTRES: raise HTTPException(404, "no such centre")

def _cookie(resp: Response, value: str, request: Request):
    resp.set_cookie(auth.COOKIE, value, max_age=auth.TTL, httponly=True, samesite="strict", path="/",
                    secure=request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https")

class Share(BaseModel): share_hex: str = Field(max_length=64)
class Login(BaseModel): username: str = Field(max_length=32); password: str = Field(max_length=200); code: str = Field("", max_length=12)
class Code(BaseModel): code: str = Field(max_length=12)
class PwOnly(BaseModel): password: str = Field(max_length=200)
class Pw(BaseModel): old: str = Field(max_length=200); new: str = Field(max_length=200)
class Leak(BaseModel): items: list[Annotated[str, Field(max_length=2000)]] = Field(max_length=200)
class NewUser(BaseModel): username: str = Field(max_length=32); password: str = Field(max_length=200)
class Seal(BaseModel):
    release_at: int = Field(ge=0, le=2**32 - 1); bank_csv: str = Field("", max_length=1_900_000)
    bank_sha: str = Field("", pattern="^[0-9a-f]{0,64}$")  # the registrar's bank the admin approved from the brief
    release_in: int = Field(0, ge=0, le=60)  # demo only: open to trustees this many seconds after sealing finishes
class Bank(BaseModel): bank_csv: str = Field(min_length=1, max_length=1_900_000)
class Confirm(BaseModel): confirm: str = Field(max_length=16)
class CopyReq(BaseModel): kind: str = Field(pattern="^(screen|print)$"); device: str = Field("", pattern="^[0-9a-f]{0,32}$")

# ---------- public ----------
@app.get("/api/state")
@app.get("/state")
def state():
    e = exam(False)
    return dict(phase=phase(), centres=N_CENTRES, papers=N_CENTRES, questions=len(e.bank) if e else 0,
                merkle_root=e.root.hex() if e else None, release_time=e.T if e else None, now=now(),
                approvals=sorted(approvals()), released=released(), audit_len=log.count(), audit_head=log.h.hex(),
                pubkey_hex=e.pub.public_bytes_raw().hex() if e else None, claude=llm.enabled())

@app.get("/flow")
def flow():
    e = exam(False)
    return dict(phase=phase(), bank=len(e.bank) if e else 0, setters=len({q["setter"] for q in e.bank}) if e else 0,
                papers=len(e.papers) if e else 0, sealed=len(e.sealed) if e else 0, offline=len(offline),
                shares_claimed=5 - db.read("SELECT COUNT(*) FROM meta WHERE k LIKE ?", "share_")[0][0] if e else 0,
                approvals=len(approvals()), released=released(), opened=db.read("SELECT COUNT(*) FROM opened")[0][0],
                leaks_traced=db.read("SELECT COUNT(*) FROM audit WHERE event LIKE ?", '%"leak"%')[0][0])

@app.get("/centres")
def centres(): return [dict(id=c, offline=c in offline) for c in range(N_CENTRES)]

@app.get("/fairness")
def fairness():
    e = exam(); sc = irt_scores(e.bank, e.papers)
    return [dict(theta=t, min=float(sc[:, i].min()), max=float(sc[:, i].max())) for i, t in enumerate((-1, 0, 1))]

@app.get("/api/checkpoint")
def checkpoint(nonce: str = ""):
    """Signed tree head: exam, audit length and head hash, Merkle root, time. Anyone can verify and keep it to catch a rewrite later."""
    e, eid = exam(False), db.get("exam_id")
    last = db.read("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")  # one read: length and head always match
    if not re.fullmatch(r"[0-9a-f]{0,64}", nonce): raise HTTPException(422, "nonce: up to 64 lowercase hex characters")
    f = [eid or "-", last[0][0] if last else 0, last[0][1] if last else "0" * 64, e.root.hex() if e else "-", e.T if e else 0, now(), nonce or "-"]
    d = dict(exam_id=eid, audit_len=f[1], audit_head=f[2], merkle_root=e.root.hex() if e else None, release_time=e.T if e else None, at=f[5], nonce=nonce or None)
    return d | _signed("ghostpaper-checkpoint-v1\n" + "\n".join(map(str, f)))

@app.get("/api/certificate")
def certificate():
    """The exam's signed birth certificate: what was sealed, when it opens, which key signs release codes, each share's hash."""
    e = exam()
    d = dict(exam_id=db.get("exam_id"), sealed_at=db.get("sealed_at"), release_time=e.T, centres=N_CENTRES, papers=len(e.papers),
             questions=len(e.bank), merkle_root=e.root.hex(), token_pub=e.pub.public_bytes_raw().hex(),
             share_hashes=[h.hex() for h in e.share_hashes], log_pub=LOG_PUB)
    return d | _signed("ghostpaper-certificate-v1\n" + json.dumps(d, sort_keys=True, separators=(",", ":")))

def _proof(e, c): return [dict(sibling=s.hex(), right=bool(r)) for s, r in proof(e.lv, c)]

@app.get("/centre/{c}/proof")
def centre_proof(c: int):
    _centre(c); e = exam()
    return dict(centre=c, bundle_hash=e.leaves[c].hex(), root=e.root.hex(), proof=_proof(e, c))

@app.get("/centre/{c}/bundle")
def centre_bundle(c: int):
    """What a centre downloads days ahead: useless without the release code AND its own credential."""
    _centre(c); e = exam()
    return dict(centre=c, sealed_hex=e.sealed[c].hex(), pubkey_hex=e.pub.public_bytes_raw().hex(), proof=_proof(e, c))

@app.get("/centre/{c}/token")
def centre_token(c: int):
    _centre(c); e = exam(); m = master()
    if m is None: raise HTTPException(403, "not released")
    tok = release_token(m, c, c, e.T, e.creds[c])  # public by design (SMS): the key inside is masked per centre
    return dict(centre=c, token_hex=tok.hex(), bytes=len(tok), sms=base64.b64encode(tok).decode())

@app.get("/")
def ui(): return FileResponse(os.path.join(HERE, "ui.html"))

@app.get("/static/{name:path}")
def static(name: str):
    p = os.path.realpath(os.path.join(STATIC, name))
    if not p.startswith(os.path.realpath(STATIC) + os.sep) or not os.path.isfile(p): raise HTTPException(404, "not found")
    return FileResponse(p)

# ---------- auth ----------
@app.post("/auth/login")
def login(b: Login, request: Request, response: Response):
    user, tok = auth.login(b.username, b.password, _ip(request), b.code)
    _cookie(response, tok, request); return user

@app.get("/auth/demo-accounts")
def demo_accounts():
    """Only when the owner turned demo sign-ins on (`manage.py demo on`): test accounts sharing one published password."""
    d = db.get("demo_logins")
    if not d: raise HTTPException(404, "demo sign-ins are off")
    return d

def _demo_user(u): d = db.get("demo_logins"); return bool(d) and u["username"] in d["accounts"]

@app.get("/demo/secret")
def demo_secret(request: Request):
    """Demo mode only, demo accounts only: the signed-in trustee's key share or centre's credential, for a one-tap fill.
    Real accounts never get this: their share is shown once and the credential comes on the registrar's slip."""
    u = auth.need(request, "trustee", "centre")
    if not _demo_user(u): raise HTTPException(404, "demo sign-ins are off")
    e = exam()
    if u["role"] == "centre": return dict(cred_hex=e.creds[u["centre"]].hex())
    i = int(u["username"][-1]); row = db.get(f"share{i}") or db.get(f"demo_share{i}")
    if not row: raise HTTPException(404, "no demo share for this exam")
    return dict(share_hex=_dec(bytes.fromhex(row), b"pending%d" % i).hex())

@app.get("/demo/sample-leak")
def demo_sample_leak(request: Request):
    """Demo mode, demo investigator only: five questions as one centre's opened copy shows them (invisible marks kept),
    to paste into the leak desk. The answer comes back too, so the demo can show the trace was right."""
    u = auth.need(request, "investigator")
    if not _demo_user(u): raise HTTPException(404, "demo sign-ins are off")
    e = exam()
    if not released(): raise HTTPException(403, "papers are not open yet: a leak can only come from an opened paper")
    rng = secrets.SystemRandom(); opened = [r[0] for r in db.read("SELECT DISTINCT centre FROM copies")]
    c = rng.choice(opened) if opened else rng.randrange(len(e.papers))  # prefer a centre with a logged copy, so the copy is traced too
    cp = rng.choice(_copies(c))["copy"] if opened else None
    lines = []
    for i in rng.sample(e.papers[c], 5):
        t = apply_variant(e.texts[i], c, e.vsecret)
        lines.append(apply_copy(t, copy_plan(e.vsecret, c, cp, e.texts[i])) if cp else t)
    return dict(lines=lines, centre=c, copy=cp)

@app.post("/auth/logout")
def logout(request: Request, response: Response):
    u = auth.current(request)
    if u: auth.bump(u["username"])  # kills every copy of the session, stolen ones included
    response.delete_cookie(auth.COOKIE, path="/"); return dict(ok=True)

@app.get("/auth/me")
def me(request: Request): u = auth.need(request, temp_ok=True); return u | dict(mfa=auth.mfa_enabled(u["username"]))

@app.post("/auth/mfa/setup")
def mfa_setup(b: PwOnly, request: Request): return auth.mfa_setup(auth.need(request)["username"], b.password)

@app.post("/auth/mfa/enable")
def mfa_enable(b: Code, request: Request, response: Response):
    u = auth.need(request)["username"]; _cookie(response, auth.mfa_set(u, b.code, True), request); log.add({"e": "mfa_on", "u": u}); return dict(ok=True)

@app.post("/auth/mfa/disable")
def mfa_disable(b: Code, request: Request, response: Response):
    u = auth.need(request)["username"]; _cookie(response, auth.mfa_set(u, b.code, False), request); log.add({"e": "mfa_off", "u": u}); return dict(ok=True)

@app.post("/admin/users/{name}/mfa/clear")
def admin_clear_mfa(name: str, request: Request):
    """Lost phone. Allowed even for a frozen trustee: it hands over nothing (password and key share are untouched)."""
    a = auth.need(request, "admin")
    if name == "admin": raise HTTPException(403, "clear the admin's two-step from the server: python manage.py clearmfa admin")
    _demo_admin_limit(a, name)
    auth.mfa_clear(name); log.add({"e": "mfa_cleared", "u": name, "by": a["username"]}); return dict(ok=True)

@app.post("/auth/password")
def password(b: Pw, request: Request, response: Response):
    u = auth.need(request, temp_ok=True)
    _cookie(response, auth.change_password(u["username"], b.old, b.new), request); return dict(ok=True)

# ---------- admin ----------
@app.get("/admin/users")
def admin_users(request: Request):
    auth.need(request, "admin")
    on = {r[0] for r in db.read("SELECT username FROM mfa WHERE enabled=1")}
    return [dict(username=u, role=r, centre=c, last_login=l, must_change=bool(m), mfa=u in on) for u, r, c, l, m in
            db.read("SELECT username, role, centre, last_login, must_change FROM users ORDER BY role, username")]

@app.post("/admin/users")
def admin_add_user(b: NewUser, request: Request):
    a = auth.need(request, "admin"); name = b.username.strip().lower()
    if name == "admin": raise HTTPException(403, "change your own password from your account")
    _demo_admin_limit(a, name)
    _trustee_frozen(name)
    try: auth.add_user(name, b.password, must_change=True)
    except ValueError as err: raise HTTPException(422, str(err))
    log.add({"e": "user_set", "u": name, "by": a["username"]}); return dict(ok=True, username=name)

def _demo_admin_limit(a, name):
    """The demo controller's password is published, so it may touch demo accounts only, never real ones."""
    if _demo_user(a) and name not in db.get("demo_logins")["accounts"]: raise HTTPException(403, "the demo controller can manage demo accounts only")

def _trustee_frozen(name):
    """While an exam is sealed nobody, admin included, may reset or replace a trustee: that would hand over their key share."""
    if name.startswith("trustee") and db.read("SELECT 1 FROM users WHERE username=?", name) and exam(False):
        raise HTTPException(409, "trustee accounts are locked while an exam is sealed; archive the exam first")

@app.post("/admin/users/{name}/delete")
def admin_delete_user(name: str, request: Request):
    a = auth.need(request, "admin")
    if name == "admin": raise HTTPException(403, "the admin account can't be deleted")
    _demo_admin_limit(a, name)
    _trustee_frozen(name)
    with db.tx() as t:
        if not t.one("SELECT 1 FROM users WHERE username=?", name): raise HTTPException(404, "no such user")
        t.run("DELETE FROM users WHERE username=?", name); t.run("DELETE FROM mfa WHERE username=?", name); log.add({"e": "user_deleted", "u": name, "by": a["username"]}, t)
    return dict(ok=True)

def _parse_bank(csv_text):
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as f: f.write(csv_text)
    try: return load_bank(f.name)
    except Exception as err: raise HTTPException(422, f"question bank: {err}")
    finally: os.unlink(f.name)

@app.post("/admin/exam")
def admin_seal(b: Seal, request: Request):
    a = auth.need(request, "admin")
    if b.release_in and not _demo_user(a): raise HTTPException(403, "a release seconds after sealing is for the demo only; set a release time")
    if exam(False): raise HTTPException(409, "an exam is already sealed; archive it first")
    if not b.release_in and b.release_at <= now(): raise HTTPException(422, "release time must be in the future")
    if b.bank_csv: bank = _parse_bank(b.bank_csv)
    elif (p := db.get("bank_pending")):
        if b.bank_sha != (db.get("bank_info") or {}).get("sha256"):  # seal only the bank whose brief the admin approved
            raise HTTPException(409, "the question bank changed since you approved its brief; review the new brief")
        bank = _parse_bank(_dec(bytes.fromhex(p), b"bank").decode())
    else: raise HTTPException(422, "no question bank yet: the registrar uploads it, or attach the CSV here")
    ex, shares = ceremony(b.release_at, bank)
    if b.release_in: ex["T"] = now() + b.release_in  # T is not signed into the papers, so it can be set once they are built
    eid, root = secrets.token_hex(8), Exam(ex).root.hex()
    blob = base64.b64encode(_enc(zlib.compress(json.dumps(ex).encode(), 6), b"exam:" + eid.encode())).decode()
    with db.tx() as t:
        if t.one("SELECT 1 FROM meta WHERE k='exam_id'"): raise HTTPException(409, "an exam was sealed meanwhile")
        db.put("exam", blob, t)
        for i, s in enumerate(shares, 1): db.put(f"share{i}", _enc(s, b"pending%d" % i).hex(), t)
        db.put("released", False, t); db.put("exam_id", eid, t); db.put("sealed_at", now(), t)
        t.run("DELETE FROM meta WHERE k IN ('bank_pending', 'bank_info')")  # the bank now lives only inside the sealed exam
        log.add({"e": "sealed", "exam": eid, "release_at": ex["T"], "root": root, "by": a["username"], "approved_bank": b.bank_sha or None}, t)
    return dict(ok=True, phase="sealed", release_time=ex["T"])

@app.post("/admin/exam/archive")
def admin_archive(b: Confirm, request: Request):
    a = auth.need(request, "admin")
    if b.confirm != "ARCHIVE": raise HTTPException(422, 'type ARCHIVE to confirm')
    with db.tx() as t:
        eid = t.one("SELECT v FROM meta WHERE k='exam_id'")
        if not eid: raise HTTPException(404, "no exam sealed yet")
        t.run("DELETE FROM approvals"); t.run("DELETE FROM opened"); t.run("DELETE FROM copies")
        t.run("DELETE FROM meta WHERE k IN ('exam', 'exam_id', 'released', 'share1', 'share2', 'share3', 'share4', 'share5', 'sealed_at', 'demo_share1', 'demo_share2', 'demo_share3', 'demo_share4', 'demo_share5')")
        log.add({"e": "archived", "exam": json.loads(eid[0]), "by": a["username"]}, t)
    return dict(ok=True, phase="setup")

# ---------- trustee ----------
def _trustee(request): return int(auth.need(request, "trustee")["username"][-1])

@app.get("/trustee/me")
def trustee_me(request: Request):
    i = _trustee(request)
    return dict(trustee=i, claimed=bool(exam(False)) and db.get(f"share{i}") is None, approved=i in approvals())

@app.post("/trustee/claim")
def trustee_claim(request: Request):
    i = _trustee(request); exam(); ip = _ip(request); keep = _demo_user(auth.current(request))
    with db.tx() as t:
        row = t.one("SELECT v FROM meta WHERE k=?", f"share{i}")
        if not row: raise HTTPException(410, "already claimed")
        t.run("DELETE FROM meta WHERE k=?", f"share{i}"); log.add({"e": "share_claimed", "t": i, "from": ip}, t)
        if keep: db.put(f"demo_share{i}", json.loads(row[0]), t)  # demo mode: keep it for the fill button
    return dict(share_hex=_dec(bytes.fromhex(json.loads(row[0])), b"pending%d" % i).hex())

@app.post("/trustee/approve")
def approve(b: Share, request: Request):
    i = _trustee(request); e = exam(); at = now()
    if at < e.T: raise HTTPException(403, "before release time")
    try: raw = bytes.fromhex(b.share_hex.strip())
    except ValueError: raise HTTPException(401, "bad share")
    if not hmac.compare_digest(hashlib.sha256(raw).digest(), e.share_hashes[i - 1]): raise HTTPException(401, "bad share")
    with db.tx() as t:
        have = {r[0] for r in t.all("SELECT trustee FROM approvals")}
        rel = t.one("SELECT v FROM meta WHERE k='released'")
        if i not in have and not (rel and json.loads(rel[0])):
            t.run("INSERT INTO approvals (trustee, share, at) VALUES (?, ?, ?)", i, _enc(raw, b"share%d" % i).hex(), at)
            log.add({"e": "approve", "t": i, "at": at}, t); have.add(i)
            if len(have) >= 3: db.put("released", True, t); log.add({"e": "release", "at": at}, t)
    return dict(approvals=sorted(have))

# ---------- registrar ----------
@app.post("/registrar/bank")
def registrar_bank(b: Bank, request: Request):
    """The registrar uploads the question bank; it waits encrypted until the admin seals. Re-upload replaces it."""
    return _store_bank(b.bank_csv, auth.need(request, "registrar"))

@app.post("/demo/sample-bank")
def demo_sample_bank(request: Request):
    """Demo mode, demo registrar only: makes demo-sample-jee-question-paper (3,000 original JEE-style questions)
    and stores it in the database exactly like an upload. It is never written to a file or offered as a download."""
    u = auth.need(request, "registrar")
    if not _demo_user(u): raise HTTPException(404, "demo sign-ins are off")
    return _store_bank(jee_bank.make_csv(secrets.randbits(64)), u, jee_bank.NAME)

def _store_bank(csv_text, u, name=None):
    if exam(False): raise HTTPException(409, "an exam is already sealed; the bank can change only after it is archived")
    bank = _parse_bank(csv_text)
    info = dict(questions=len(bank), setters=len({q["setter"] for q in bank}), topics=len({q["topic"] for q in bank}),
                sha256=hashlib.sha256(csv_text.encode()).hexdigest(), by=u["username"], at=now(), **_brief(bank))
    if name: info["name"] = name
    with db.tx() as t:
        if t.one("SELECT 1 FROM meta WHERE k='exam_id'"): raise HTTPException(409, "an exam was sealed meanwhile")
        db.put("bank_pending", _enc(csv_text.encode(), b"bank").hex(), t); db.put("bank_info", info, t)
        log.add({"e": "bank_uploaded", "q": info["questions"], "sha256": info["sha256"], "by": u["username"]}, t)
    return info

def _brief(bank):
    """What the exam controller reviews before sealing: the bank's shape and the fairness each paper must meet. Never question text."""
    tgt = irt_matrix(bank).mean(1) * N_TOPICS * PER_TOPIC  # expected marks of a paper for a weak, average and strong student
    return dict(difficulty=[sum(q["diff"] == d for q in bank) for d in range(1, 6)], papers=N_CENTRES, per_paper=N_TOPICS * PER_TOPIC,
                per_topic=PER_TOPIC, setter_cap=SETTER_CAP, target=[round(float(x), 2) for x in tgt], tolerance=FAIR_TOL)

@app.get("/registrar/bank")
def registrar_bank_info(request: Request):
    auth.need(request, "registrar", "admin")
    return db.get("bank_info") or {}

@app.get("/registrar/credential/{c}")
def registrar_credential(c: int, request: Request):
    u = auth.need(request, "registrar"); _centre(c); e = exam()
    log.add({"e": "credential_viewed", "c": c, "by": u["username"]})
    return dict(centre=c, cred_hex=e.creds[c].hex())

# ---------- centre ----------
@app.get("/centre/me")
def centre_me(request: Request):
    c = auth.need(request, "centre")["centre"]
    return dict(centre=c, offline=c in offline, released=released(), opened=bool(db.read("SELECT 1 FROM opened WHERE centre=?", c)))

@app.post("/centre/me/opened")
def centre_opened(request: Request):
    c = auth.need(request, "centre")["centre"]
    if not released(): raise HTTPException(403, "not released")
    at = now()
    with db.tx() as t:
        if not t.one("SELECT 1 FROM opened WHERE centre=?", c):
            t.run("INSERT INTO opened (centre, at) VALUES (?, ?)", c, at); log.add({"e": "open", "c": c}, t)
    return dict(ok=True)

MAX_COPIES = 50  # per centre per exam: enough for every screen and printout, small enough to stop spam

@app.post("/centre/me/copy")
def centre_copy(b: CopyReq, request: Request):
    """Every screen view or printout of the opened paper is its own numbered copy: when, which device, from where.
    Returns the invisible mark plan the browser adds to this copy, so a leak can name the copy, not only the centre."""
    c = auth.need(request, "centre")["centre"]; e = exam()
    if not released(): raise HTTPException(403, "not released")
    at, ip, ua = now(), _ip(request), (request.headers.get("user-agent") or "")[:160]
    with db.tx() as t:
        n = t.one("SELECT COUNT(*) FROM copies WHERE centre=?", c)[0] + 1
        if n > MAX_COPIES: raise HTTPException(429, "this centre has reached its copy limit; call the exam controller")
        t.run("INSERT INTO copies (centre, copy, kind, at, ip, ua, device) VALUES (?, ?, ?, ?, ?, ?, ?)", c, n, b.kind, at, ip, ua, b.device)
        if not t.one("SELECT 1 FROM opened WHERE centre=?", c):
            t.run("INSERT INTO opened (centre, at) VALUES (?, ?)", c, at); log.add({"e": "open", "c": c}, t)
        log.add({"e": "copy", "c": c, "n": n, "kind": b.kind, "device": b.device[:8], "from": ip}, t)
    return dict(copy=n, kind=b.kind, at=at, plan=[copy_plan(e.vsecret, c, n, e.texts[q]) for q in e.papers[c]])

def _copies(c):
    return [dict(copy=r[0], kind=r[1], at=r[2], ip=r[3], ua=r[4], device=r[5])
            for r in db.read("SELECT copy, kind, at, ip, ua, device FROM copies WHERE centre=? ORDER BY copy", c)]

# ---------- investigator ----------
@app.get("/investigator/copies/{c}")
def investigator_copies(c: int, request: Request):
    auth.need(request, "investigator"); _centre(c); exam()
    return _copies(c)

def _setter_check(e, ids, cover):
    """Do the leaked questions all come from one setter? A centre's paper holds at most 6 of any setter's questions, so a
    leak that is mostly one setter's work AND that no single paper explains points before sealing, to that setter.
    If one paper does explain it, the centre stays the suspect: a centre leaker can pick one setter's questions on purpose."""
    if len(ids) < 3: return None
    count = {}
    for q in ids: s = e.bank[q]["setter"]; count[s] = count.get(s, 0) + 1
    s, n = max(count.items(), key=lambda x: x[1]); k = len(ids)
    name = next((q.get("setter_name") for q in e.bank if q["setter"] == s and q.get("setter_name")), f"setter {s}")
    return dict(name=name, count=n, of=k, flagged=n >= 3 and n >= 0.8 * k and len(cover) > 1)

@app.post("/leak")
def leak(b: Leak, request: Request):
    auth.need(request, "investigator"); e = exam(); texts = e.texts
    matched, misses, marks, seq = set(), [], [], {}  # seq: bank id -> where it first appeared in the leak (order clue)
    for pos, raw in enumerate(x[:500] for x in b.items):
        ids, _ = match_items(texts, [normalise(raw)])
        if ids: matched.add(ids[0]); marks.append((raw, ids[0])); seq.setdefault(ids[0], pos)
        else: misses.append((pos, raw))
    fixed, fab, rescued = llm.clean([r for _, r in misses]), 0, 0  # Claude only rewrites lines we couldn't match; {} when off or failing
    for i, (pos, raw) in enumerate(misses):
        ids = match_items(texts, [normalise(fixed[i])])[0] if i in fixed else []
        if ids: matched.add(ids[0]); marks.append((raw, ids[0])); seq.setdefault(ids[0], pos); rescued += 1  # marks still read from the raw text
        else: fab += 1
    ids = sorted(matched); a = attribute(e.M, ids, k=N_CENTRES)
    post = dict(a["top"]); clues = dict(questions=bool(ids), marks=False, order=None, copy=False)
    def fits(centre):  # forged or damaged marks must not accuse anyone
        got = [mark_fit(raw, e.vsecret, centre, texts[q]) for raw, q in marks]
        right, seen = sum(g for g, _ in got), sum(n for _, n in got)
        return seen >= 8 and right >= 0.9 * seen
    if a["ambiguous"] and len(a["cover"]) == 1:  # break ties among the centres whose papers fit
        cands, score = a["ambiguous"], dict.fromkeys(a["ambiguous"], 0.0)
        if any(fits(c) for c in cands):  # the centre's invisible marks
            clues["marks"] = True
            for raw, q in marks:
                for c, ll in decode_variant(raw, e.vsecret, cands, question=texts[q]).items(): score[c] += ll
        if clues["marks"]: post = combine_scores(post, score)
        order = sorted(seq, key=seq.get)
        if len(order) >= 3:  # question order: shown as a hint only. The leaker controls line order, so letting it move the
            o = order_signature(e.papers, order, cands)  # ranking would let them sort lines like a rival's paper to frame it
            full = math.comb(len(order), 2) * math.log(0.9 / 0.5)
            fit = [c for c in cands if o[c] >= full - 1e-9]
            if len(fit) == 1: clues["order"] = fit[0]
    ranked = sorted(post.items(), key=lambda x: -x[1])
    ent = -sum(p * math.log2(p) for _, p in ranked if p > 0)
    best = ranked[0][0] if ranked else None
    setter = _setter_check(e, ids, a["cover"]) if ranked else None
    source = ("none" if not ranked else "setter" if setter and setter["flagged"] else "centre" if len(a["cover"]) == 1
              else "centres" if len(a["cover"]) == 2 else "bank_or_centres")
    copy_match, copies, copy_note = None, [], ""
    if source == "centre":  # which screen or printout of that centre's paper
        copies = _copies(best)
        if not copies: copy_note = "no copies registered for this centre (not opened, or opened offline)"
        elif not any(copy_fit(raw, e.vsecret, best, 1, texts[q])[2] for raw, q in marks):
            copy_note = "the leak carries no copy marks (retyped, photographed or stripped); check the visible stamp on any photo"
        else:
            fit = []
            for cp in copies:
                got = [copy_fit(raw, e.vsecret, best, cp["copy"], texts[q]) for raw, q in marks]
                right, seen = sum(g[0] for g in got), sum(g[1] for g in got)
                if seen >= 8 and right >= 0.9 * seen: fit.append((cp, right, seen))
            if len(fit) == 1:
                cp, right, seen = fit[0]; copy_match = dict(cp, marks=f"{right} of {seen}"); clues["copy"] = True
            else: copy_note = "copy marks found but they match no single copy (damaged or mixed)"
    if ranked: log.add({"e": "leak", "top": best, "items": len(b.items), "source": source, "copy": copy_match["copy"] if copy_match else None})
    return dict(matched_ids=ids, fabricated=fab, top=[dict(centre=c, posterior=p) for c, p in ranked[:5]],
                ambiguous=[c for c, p in ranked if p >= 0.1 * ranked[0][1]] if ranked else [], cover=a["cover"],
                entropy_bits=ent, confidence=ranked[0][1] if ranked else 0.0, claude=llm.enabled(), rescued_by_claude=rescued,
                source=source, setter=setter, clues=clues, copy_match=copy_match, copies=copies[-20:], copy_note=copy_note)

@app.get("/audit")
def audit(request: Request, offset: int = -1):
    auth.need(request, "investigator", "admin")
    e = log.e
    start = max(0, len(e) - 100) if offset < 0 else offset
    return dict(valid=log.verify(entries=e), head=(e[-1][1] if e else b"\0" * 32).hex(), total=len(e), offset=start,
                milestones=[ev for ev, _ in e if ev["e"] in ("sealed", "approve", "release", "archived")],
                entries=[dict(event=ev, hash=h.hex()) for ev, h in e[start:start + 100]])
