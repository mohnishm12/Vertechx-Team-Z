"""Shared state for every server instance: Postgres when DATABASE_URL is set (Vercel/Neon), else SQLite (GP_DB path,
default in-memory). Everything that changes at runtime lives here, so any number of instances agree.
The exam itself (bank, papers, sealed bundles, secrets) is one AES-GCM encrypted blob under key GP_STATE_KEY."""
import json, os, sqlite3, threading, time
from contextlib import contextmanager

URL = os.getenv("DATABASE_URL") or os.getenv("POSTGRES_URL")
PG = bool(URL)
_local = threading.local()
_lite_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals (trustee INTEGER PRIMARY KEY, share TEXT NOT NULL, at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, event TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, role TEXT NOT NULL, centre INTEGER, pw TEXT NOT NULL,
    ver INTEGER NOT NULL DEFAULT 0, must_change INTEGER NOT NULL DEFAULT 0, last_login BIGINT);
CREATE TABLE IF NOT EXISTS fails (username TEXT NOT NULL, at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS opened (centre INTEGER PRIMARY KEY, at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS hits (ip TEXT NOT NULL, at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS copies (centre INTEGER NOT NULL, copy INTEGER NOT NULL, kind TEXT NOT NULL, at BIGINT NOT NULL,
    ip TEXT NOT NULL, ua TEXT NOT NULL, device TEXT NOT NULL, PRIMARY KEY (centre, copy));
CREATE TABLE IF NOT EXISTS mfa (username TEXT PRIMARY KEY, secret TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, last_step BIGINT NOT NULL DEFAULT 0);
"""

def _connect():
    if PG:
        import psycopg
        return psycopg.connect(URL, autocommit=False, connect_timeout=10)
    c = sqlite3.connect(os.getenv("GP_DB", ":memory:"), check_same_thread=False, isolation_level=None)
    c.execute("PRAGMA journal_mode=WAL") if os.getenv("GP_DB") else None
    return c

_shared = None  # sqlite :memory: must be one connection for the whole process
def _conn():
    global _shared
    if not PG:
        if _shared is None: _shared = _connect()
        return _shared
    c = getattr(_local, "c", None)
    if c is None or c.closed: c = _local.c = _connect()
    return c

@contextmanager
def tx(lock=True):
    """One transaction. Postgres: serialised writers via an advisory lock (cheap, enough for this traffic).
    SQLite: one process-wide lock + BEGIN IMMEDIATE."""
    if getattr(_local, "in_tx", False): raise RuntimeError("nested db.tx(): pass the open transaction instead")
    _local.in_tx = True
    try:
        with _tx(lock) as t: yield t
    finally: _local.in_tx = False

@contextmanager
def _tx(lock):
    c = _conn()
    if PG:
        try:
            with c.cursor() as cur:
                if lock: cur.execute("SELECT pg_advisory_xact_lock(4242)")  # readers skip it
                yield _Cur(cur)
            c.commit()
        except BaseException:
            c.rollback(); raise
    else:
        with _lite_lock:
            c.execute("BEGIN IMMEDIATE")
            try: yield _Cur(c.cursor()); c.execute("COMMIT")
            except BaseException:
                if c.in_transaction: c.execute("ROLLBACK")  # sqlite may already have rolled back (disk full, busy)
                raise

class _Cur:
    def __init__(self, cur): self.cur = cur
    def run(self, sql, *args):
        self.cur.execute(sql.replace("?", "%s") if PG else sql, args); return self
    def one(self, sql, *args): return self.run(sql, *args).cur.fetchone()
    def all(self, sql, *args): return self.run(sql, *args).cur.fetchall()

def read(sql, *args):
    with tx(lock=False) as t: return t.all(sql, *args)

def init():
    with tx() as t:
        for stmt in filter(str.strip, SCHEMA.split(";")): t.run(stmt)

# ---------- small typed helpers ----------
def get(k, default=None):
    r = read("SELECT v FROM meta WHERE k=?", k)
    return json.loads(r[0][0]) if r else default

def put(k, v, t=None):
    sql = "INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v"
    (t.run(sql, k, json.dumps(v)) if t else _put1(sql, k, v))

def _put1(sql, k, v):
    with tx() as t: t.run(sql, k, json.dumps(v))

def put_once(k, v):
    """Insert if absent and return whatever is stored (first writer wins across instances)."""
    with tx() as t:
        t.run("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO NOTHING", k, v)
        return t.one("SELECT v FROM meta WHERE k=?", k)[0]

def now(): return int(time.time())
