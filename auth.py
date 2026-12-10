"""Logins: scrypt password hashes in the DB, stateless signed session cookies, lockout after repeated failures.
A session is `username.ver.expiry.hmac`; bumping a user's `ver` (password change, logout-all) kills old cookies."""
import base64, hashlib, hmac, os, re, secrets, struct, time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, Request
import db

COOKIE, TTL = "gp_session", 8 * 3600
ROLES = ("admin", "trustee", "registrar", "centre", "investigator")
MAX_FAILS, WINDOW = 10, 15 * 60
_KEY = [b"", None]

def set_key(k: bytes):
    _KEY[0] = hashlib.sha256(b"gp-session|" + k).digest()
    _KEY[1] = AESGCM(hashlib.sha256(b"gp-mfa|" + k).digest())  # TOTP secrets are stored encrypted

# ---------- two-step sign-in: TOTP, RFC 6238 (SHA-1, 6 digits, 30 s), as every authenticator app expects ----------
def _totp(secret: bytes, step: int):
    d = hmac.new(secret, struct.pack(">Q", step), hashlib.sha1).digest(); o = d[-1] & 15
    return "%06d" % ((struct.unpack(">I", d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000)

def _mfa_row(t, username):
    r = t.one("SELECT secret, enabled, last_step FROM mfa WHERE username=?", username)
    if not r: return None
    raw = bytes.fromhex(r[0]); return _KEY[1].decrypt(raw[:12], raw[12:], b"mfa:" + username.encode()), bool(r[1]), r[2]

def _mfa_check(t, username, code, secret, last):
    """True and burns the step if `code` is valid now (one step of clock drift either way) and newer than the last one used."""
    code, step = (code or "").strip().replace(" ", ""), int(time.time()) // 30
    if not (code.isascii() and code.isdigit() and len(code) == 6): return False
    for s in (step - 1, step, step + 1):
        if s > last and hmac.compare_digest(_totp(secret, s), code):
            t.run("UPDATE mfa SET last_step=? WHERE username=?", s, username); return True
    return False

def mfa_enabled(username):
    r = db.read("SELECT enabled FROM mfa WHERE username=?", username); return bool(r and r[0][0])

def mfa_setup(username, password):
    """Needs the password again: a stolen session cookie alone can't enrol the thief's authenticator."""
    row = db.read("SELECT pw FROM users WHERE username=?", username)
    if not row or not check_pw(password or "", row[0][0]): raise HTTPException(401, "password is wrong")
    secret = os.urandom(20); n = os.urandom(12)
    enc = (n + _KEY[1].encrypt(n, secret, b"mfa:" + username.encode())).hex()
    with db.tx() as t:
        r = t.one("SELECT enabled FROM mfa WHERE username=?", username)
        if r and r[0]: raise HTTPException(409, "two-step sign-in is already on")
        t.run("DELETE FROM mfa WHERE username=?", username)
        t.run("INSERT INTO mfa (username, secret, enabled, last_step) VALUES (?, ?, 0, 0)", username, enc)
    b32 = base64.b32encode(secret).decode().rstrip("=")
    return dict(secret=b32, otpauth_uri=f"otpauth://totp/Ghost%20Paper:{username}?secret={b32}&issuer=Ghost%20Paper&digits=6&period=30")

def mfa_set(username, code, on):
    """Turn two-step on or off with a current code. Wrong codes count toward a lockout; success signs out every other session."""
    key, now = f"mfa|{username}", db.now()
    with db.tx() as t:
        t.run("DELETE FROM fails WHERE at < ?", now - WINDOW)
        if t.one("SELECT COUNT(*) FROM fails WHERE username=?", key)[0] >= MAX_FAILS: raise HTTPException(429, "too many wrong codes, try again in 15 minutes")
        r = _mfa_row(t, username)
        if not r or (on and r[1]) or (not on and not r[1]): raise HTTPException(409, "nothing to change")
        ok = _mfa_check(t, username, code, r[0], r[2])
        if ok:
            if on: t.run("UPDATE mfa SET enabled=1 WHERE username=?", username)
            else: t.run("DELETE FROM mfa WHERE username=?", username)
            t.run("UPDATE users SET ver=ver+1 WHERE username=?", username)
            ver = t.one("SELECT ver FROM users WHERE username=?", username)[0]
    if not ok:
        with db.tx() as t: t.run("INSERT INTO fails (username, at) VALUES (?, ?)", key, now)
        raise HTTPException(401, "wrong code")
    return make_session(username, ver)

def mfa_clear(username):
    """Break-glass for a lost phone (admin action): removes two-step and signs the account out. Password and key share untouched."""
    with db.tx() as t:
        if not t.one("SELECT 1 FROM mfa WHERE username=? AND enabled=1", username): raise HTTPException(404, "two-step sign-in is not on for that account")
        t.run("DELETE FROM mfa WHERE username=?", username); t.run("UPDATE users SET ver=ver+1 WHERE username=?", username)

def hash_pw(pw):
    salt = os.urandom(16)
    return "scrypt$" + salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()

def check_pw(pw, stored):
    try:
        _, salt, h = stored.split("$")
        got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(got.hex(), h)
    except Exception: return False

_DUMMY = None
def _dummy():  # equal-time path for unknown users so timing does not reveal which usernames exist
    global _DUMMY
    _DUMMY = _DUMMY or hash_pw(secrets.token_hex(8)); return _DUMMY

def role_of(username):
    if re.fullmatch(r"trustee[1-5]", username): return "trustee", None
    m = re.fullmatch(r"centre-(\d{1,3})", username)
    if m and 0 <= int(m.group(1)) < 500: return "centre", int(m.group(1))
    if username in ("admin", "registrar", "investigator"): return username, None
    if username == "controller": return "admin", None  # demo exam controller (manage.py demo on); real admin stays "admin"
    raise ValueError("unknown account name")

def add_user(username, pw, must_change=False, t=None):
    role, centre = role_of(username)
    if len(pw) < 10: raise ValueError("password must be 10+ characters")
    sql = ("INSERT INTO users (username, role, centre, pw, must_change, ver) VALUES (?, ?, ?, ?, ?, ?) "
           "ON CONFLICT (username) DO UPDATE SET pw = excluded.pw, must_change = excluded.must_change, ver = users.ver + 1")
    args = (username, role, centre, hash_pw(pw), int(must_change), int(time.time()))  # time-based: a re-created user never revives old cookies
    if t: t.run(sql, *args); t.run("DELETE FROM mfa WHERE username=?", username)  # a reset account starts without two-step
    else:
        with db.tx() as tt: tt.run(sql, *args); tt.run("DELETE FROM mfa WHERE username=?", username)

def _sign(body): return hmac.new(_KEY[0], body.encode(), hashlib.sha256).hexdigest()

def make_session(username, ver):
    body = f"{username}.{ver}.{int(time.time()) + TTL}"
    return body + "." + _sign(body)

def login(username, pw, ip="?", code=None):
    username = (username or "").strip().lower()[:32]
    now, key = db.now(), f"{username}|{ip}"[:96]  # per address: strangers can't lock a trustee out
    with db.tx() as t:
        t.run("DELETE FROM fails WHERE at < ?", now - WINDOW)
        if t.one("SELECT COUNT(*) FROM fails WHERE username=?", key)[0] >= MAX_FAILS:
            raise HTTPException(429, "too many failed logins, try again in 15 minutes")
        if t.one("SELECT COUNT(*) FROM fails WHERE username LIKE ?", username + "|%")[0] >= 5 * MAX_FAILS:  # spraying from many addresses
            raise HTTPException(429, "too many failed logins, try again in 15 minutes")
        row = t.one("SELECT username, role, centre, pw, ver, must_change FROM users WHERE username=?", username)
    if not check_pw(pw or "", row[3] if row else _dummy()) or not row:
        with db.tx() as t: t.run("INSERT INTO fails (username, at) VALUES (?, ?)", key, now)
        raise HTTPException(401, "wrong username or password")
    with db.tx() as t:
        on = t.one("SELECT enabled FROM mfa WHERE username=?", username)
        m = _mfa_row(t, username) if on and on[0] else None  # pending (not confirmed) setups are ignored at sign-in
        if m and m[1] and not code: raise HTTPException(401, "code required")  # password was right: not a failure, ask for the code
        bad = bool(m and m[1]) and not _mfa_check(t, username, code, m[0], m[2])
    if bad:
        with db.tx() as t: t.run("INSERT INTO fails (username, at) VALUES (?, ?)", key, now)
        raise HTTPException(401, "wrong code")
    with db.tx() as t:
        t.run("UPDATE users SET last_login=? WHERE username=?", now, username)
        t.run("DELETE FROM fails WHERE username=?", key)
    return dict(username=row[0], role=row[1], centre=row[2], must_change=bool(row[5])), make_session(row[0], row[4])

def current(request: Request):
    """The signed-in user or None. Checks signature, expiry and that the user's version still matches."""
    tok = request.cookies.get(COOKIE, "")
    try:
        username, ver, exp, sig = tok.rsplit(".", 3)
        if not hmac.compare_digest(sig, _sign(f"{username}.{ver}.{exp}")) or int(exp) < time.time(): return None
    except (ValueError, TypeError): return None
    r = db.read("SELECT username, role, centre, ver, must_change FROM users WHERE username=?", username)
    if not r or str(r[0][3]) != ver: return None
    return dict(username=r[0][0], role=r[0][1], centre=r[0][2], must_change=bool(r[0][4]))

def need(request: Request, *roles, temp_ok=False):
    u = current(request)
    if not u: raise HTTPException(401, "please sign in")
    if u["must_change"] and not temp_ok: raise HTTPException(403, "change your temporary password first")
    if roles and u["role"] not in roles: raise HTTPException(403, "your role can't do that")
    return u

def bump(username):
    with db.tx() as t: t.run("UPDATE users SET ver=ver+1 WHERE username=?", username)

def change_password(username, old, new):
    with db.tx() as t: row = t.one("SELECT pw FROM users WHERE username=?", username)
    if not row or not check_pw(old, row[0]): raise HTTPException(401, "old password is wrong")
    if len(new) < 10 or new == old: raise HTTPException(422, "new password must be 10+ characters and different")
    with db.tx() as t: t.run("UPDATE users SET pw=?, must_change=0, ver=ver+1 WHERE username=?", hash_pw(new), username)
    with db.tx() as t: return make_session(username, t.one("SELECT ver FROM users WHERE username=?", username)[0])
