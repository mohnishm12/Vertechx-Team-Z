"""Logins: scrypt password hashes in the DB, stateless signed session cookies, lockout after repeated failures.
A session is `username.ver.expiry.hmac`; bumping a user's `ver` (password change, logout-all) kills old cookies."""
import hashlib, hmac, os, re, secrets, time
from fastapi import HTTPException, Request
import db

COOKIE, TTL = "gp_session", 8 * 3600
ROLES = ("admin", "trustee", "registrar", "centre", "investigator")
MAX_FAILS, WINDOW = 10, 15 * 60
_KEY = [b""]

def set_key(k: bytes): _KEY[0] = hashlib.sha256(b"gp-session|" + k).digest()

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
    raise ValueError("unknown account name")

def add_user(username, pw, must_change=False, t=None):
    role, centre = role_of(username)
    if len(pw) < 10: raise ValueError("password must be 10+ characters")
    sql = ("INSERT INTO users (username, role, centre, pw, must_change, ver) VALUES (?, ?, ?, ?, ?, ?) "
           "ON CONFLICT (username) DO UPDATE SET pw = excluded.pw, must_change = excluded.must_change, ver = users.ver + 1")
    args = (username, role, centre, hash_pw(pw), int(must_change), int(time.time()))  # time-based: a re-created user never revives old cookies
    if t: t.run(sql, *args)
    else:
        with db.tx() as tt: tt.run(sql, *args)

def _sign(body): return hmac.new(_KEY[0], body.encode(), hashlib.sha256).hexdigest()

def make_session(username, ver):
    body = f"{username}.{ver}.{int(time.time()) + TTL}"
    return body + "." + _sign(body)

def login(username, pw, ip="?"):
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
