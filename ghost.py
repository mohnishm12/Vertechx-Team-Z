"""Ghost Paper core: bank, paper generation, Merkle commitment, 3-of-5 release, 200-byte token, leak attribution."""
import collections, csv, hashlib, json, os, random, struct, threading
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from rapidfuzz import process, fuzz

N_CENTRES, N_TOPICS, N_SETTERS, PER_SETTER = 500, 10, 40, 75
PER_TOPIC, SETTER_CAP, FAIR_TOL = 9, 6, 0.25  # FAIR_TOL: max expected-mark deviation per ability level  # difficulty-sum tolerance around target

# ---------- bank ----------
WORDS = "alpha bravo cipher delta echo field gamma hazard index joule kernel lemma matrix nodal orbit prime quartz radius sigma tensor unit vector wave xenon yield zenith".split()

def make_bank(seed=1):
    """3000 questions: 300/topic, 75/setter, difficulty 1-5 (synthetic until organisers supply a bank)."""
    r = random.Random(seed)
    qs, setters = [], [s for s in range(N_SETTERS) for _ in range(PER_SETTER)]
    r.shuffle(setters)
    for i in range(N_TOPICS * 300):
        txt = " ".join(r.choice(WORDS) + str(r.randint(10, 99)) for _ in range(12))
        qs.append(dict(id=i, topic=i // 300, setter=setters[i], diff=r.choices([1, 2, 3, 4, 5], [2, 3, 3, 3, 2])[0], text=txt))
    return qs

def load_bank(path):
    """Organisers' real bank. CSV header: topic,setter,difficulty,text. Enforces the fixed conditions."""
    with open(path, encoding="utf-8-sig", newline="") as f: rows = list(csv.DictReader(f))
    topics = sorted({r["topic"] for r in rows}); setters = sorted({r["setter"] for r in rows})
    qs = [dict(id=i, topic=topics.index(r["topic"]), setter=setters.index(r["setter"]), setter_name=r["setter"].strip()[:60],
               diff=int(r["difficulty"]), text=" ".join(r["text"].split())) for i, r in enumerate(rows)]
    count = lambda k: sorted(collections.Counter(q[k] for q in qs).values())
    if len(qs) != 3000 or count("topic") != [300] * N_TOPICS or count("setter") != [PER_SETTER] * N_SETTERS:
        raise ValueError("bank must be 3000 questions: 10 topics x 300, 40 setters x 75")
    if any(not 1 <= q["diff"] <= 5 or not q["text"] for q in qs): raise ValueError("difficulty 1-5 and non-empty text required")
    if len({q["text"].casefold() for q in qs}) != len(qs): raise ValueError("duplicate question text")
    return qs

# ---------- paper generation ----------
def irt_matrix(bank, thetas=(-1, 0, 1)):
    """P(correct) per ability x question, logistic IRT with b=(diff-3)*0.75."""
    return 1 / (1 + np.exp(-(np.array(thetas)[:, None] - (np.array([q["diff"] for q in bank]) - 3) * 0.75)))

def repair(chosen, by_topic, PM, tgt, r, iters=400):
    """Hill-climb: swap one question for an unused same-topic one if it reduces fairness error and keeps setter cap."""
    ids = [q["id"] for q in chosen]; err = lambda: np.abs(PM[:, ids].sum(1) - tgt).max()
    cnt = {}
    for q in chosen: cnt[q["setter"]] = cnt.get(q["setter"], 0) + 1
    e = err()
    for _ in range(iters):
        if e <= FAIR_TOL * 0.6: break
        i = r.randrange(90); old = chosen[i]; new = r.choice(by_topic[old["topic"]])
        if new["id"] in ids or (new["setter"] != old["setter"] and cnt.get(new["setter"], 0) >= SETTER_CAP): continue
        ids[i] = new["id"]; e2 = err()
        if e2 < e:
            e = e2; cnt[old["setter"]] -= 1; cnt[new["setter"]] = cnt.get(new["setter"], 0) + 1; chosen[i] = new
        else: ids[i] = old["id"]
    return chosen

def make_papers(bank, seed=7):
    """One distinct paper per centre. 9/topic, <=6/setter, difficulty sum near global target, low reuse."""
    r = random.Random(seed)
    by_topic = [[q for q in bank if q["topic"] == t] for t in range(N_TOPICS)]
    PM = irt_matrix(bank); tgt = PM.mean(1) * 90  # target expected marks at theta -1,0,+1
    use = [0] * len(bank)
    papers, seen = [], set()
    while len(papers) < N_CENTRES:
        chosen, cnt = [], {}
        for t in range(N_TOPICS):
            pool = sorted(by_topic[t], key=lambda q: (use[q["id"]] + r.random() * 3))  # prefer least-used, random tie-break
            k = 0
            for q in pool:
                if cnt.get(q["setter"], 0) >= SETTER_CAP: continue
                chosen.append(q); cnt[q["setter"]] = cnt.get(q["setter"], 0) + 1; k += 1
                if k == PER_TOPIC: break
        if len(chosen) != 90: continue
        chosen = repair(chosen, by_topic, PM, tgt, r)
        if np.abs(PM[:, [q["id"] for q in chosen]].sum(1) - tgt).max() > FAIR_TOL: continue
        ids = tuple(sorted(q["id"] for q in chosen))
        if ids in seen: continue
        seen.add(ids)
        for q in chosen: use[q["id"]] += 1
        r.shuffle(chosen)  # per-paper question order is itself a fingerprint
        papers.append([q["id"] for q in chosen])
    return papers

def check_papers(bank, papers):
    ds = []
    for p in papers:
        qs = [bank[i] for i in p]
        assert len(p) == 90 and len(set(p)) == 90
        for t in range(N_TOPICS): assert sum(q["topic"] == t for q in qs) == PER_TOPIC
        c = {}
        for q in qs: c[q["setter"]] = c.get(q["setter"], 0) + 1
        assert max(c.values()) <= SETTER_CAP
        ds.append(sum(q["diff"] for q in qs))
    assert len({tuple(sorted(p)) for p in papers}) == len(papers)
    return min(ds), max(ds)

def irt_scores(bank, papers):
    PM = irt_matrix(bank); return np.array([PM[:, p].sum(1) for p in papers])  # papers x thetas

# ---------- audit log ----------
class AuditLog:
    """Hash-chained append-only log: editing any past entry breaks every later hash."""
    def __init__(self): self.e, self.h = [], b"\0" * 32; self.lock = threading.Lock()
    def add(self, ev):
        with self.lock:
            self.h = H(self.h + json.dumps(ev, sort_keys=True).encode()); self.e.append((ev, self.h))
    def verify(self, head=None, length=None):  # head/length: values an outside witness wrote down earlier
        h = b"\0" * 32
        for ev, hh in self.e:
            h = H(h + json.dumps(ev, sort_keys=True).encode())
            if h != hh: return False
        if length is not None:
            return len(self.e) >= length and (self.e[length - 1][1] if length else b'') == (head if length else b'')
        return True

# ---------- Merkle commitment ----------
H = lambda b: hashlib.sha256(b).digest()

def paper_hash(c, p):  # 0x00 = leaf; p is the sealed bundle (bytes) in the API
    return H(b"\x00" + struct.pack(">H", c) + (p if isinstance(p, bytes) else json.dumps(p).encode()))

def _node(a, b): return H(b"\x01" + a + b)  # 0x01 = inner node

def merkle(leaves):
    lv = [leaves]
    while len(lv[-1]) > 1:
        a = lv[-1]
        up = [_node(a[i], a[i + 1]) for i in range(0, len(a) - 1, 2)]
        lv.append(up + [a[-1]] if len(a) % 2 else up)  # odd node is promoted, never duplicated
    return lv

def proof(lv, i):
    out = []
    for lvl in lv[:-1]:
        if i ^ 1 < len(lvl): out.append((lvl[i ^ 1], i & 1))
        i //= 2
    return out

def verify_proof(leaf, pr, root):
    for sib, right in pr: leaf = _node(sib, leaf) if right else _node(leaf, sib)
    return leaf == root

# ---------- Shamir 3-of-5 over a 256-bit prime ----------
P = 2**256 - 189

def shamir_split(secret, n=5, k=3):
    co = [secret] + [int.from_bytes(os.urandom(32), "big") % P for _ in range(k - 1)]
    return [(x, sum(c * pow(x, i, P) for i, c in enumerate(co)) % P) for x in range(1, n + 1)]

def shamir_join(shares):
    s = 0
    for xi, yi in shares:
        num = den = 1
        for xj, _ in shares:
            if xj != xi: num = num * -xj % P; den = den * (xi - xj) % P
        s = (s + yi * num * pow(den, -1, P)) % P
    return s

class Trustee:
    """Holds one share; refuses to release before T (declared assumption: >=3 trustees not colluding early)."""
    def __init__(self, share, T, clock): self.share, self.T, self.clock = share, T, clock
    def release(self):
        if self.clock() < self.T: raise PermissionError("before release time")
        return self.share

def derive(master, info, n=32): return HKDF(hashes.SHA256(), n, None, info).derive(master.to_bytes(32, "big"))

def seal(master, c, pid, paper):
    k, nonce = derive(master, b"key%d" % c), os.urandom(12)
    return nonce + AESGCM(k).encrypt(nonce, json.dumps(paper).encode(), struct.pack(">HH", c, pid))

def _mask(cred): return derive(int.from_bytes(cred, "big"), b"mask")

def release_token(master, c, pid, T, cred):
    """1 ver + 2 centre + 2 paper + 4 time + 32 masked key + 64 Ed25519 sig = 105 bytes (<=200).
    Key is XOR-masked with the centre's pre-registered credential: a captured token alone decrypts nothing."""
    k = derive(master, b"key%d" % c)
    body = struct.pack(">BHHI", 1, c, pid, T) + bytes(a ^ b for a, b in zip(k, _mask(cred)))
    sk = Ed25519PrivateKey.from_private_bytes(derive(master, b"sign"))
    return body + sk.sign(body)

def signer_pub(master):
    return Ed25519PrivateKey.from_private_bytes(derive(master, b"sign")).public_key()

def open_token(token, pub, sealed, now, cred, centre=None):
    body, sig = token[:41], token[41:]
    pub.verify(sig, body)  # raises if forged
    ver, c, pid, T = struct.unpack(">BHHI", body[:9])
    if ver != 1 or (centre is not None and c != centre): raise ValueError("wrong version or centre")
    if now < T: raise PermissionError("early")
    pt = AESGCM(bytes(a ^ b for a, b in zip(body[9:], _mask(cred)))).decrypt(sealed[:12], sealed[12:], struct.pack(">HH", c, pid))
    return json.loads(pt)

# ---------- leak attribution ----------
def incidence(papers, n=3000):
    M = np.zeros((len(papers), n), dtype=np.float32)
    for c, p in enumerate(papers): M[c, p] = 1
    return M

def match_items(bank_texts, items, thr=80, cover=0.6):
    """A leaked line counts only if it also covers most of the bank question's words (token_set alone scores any subset 100)."""
    ids, fab = [], 0
    for t in items:
        words = set(t.casefold().split())
        top = process.extract(t.casefold(), bank_texts, scorer=fuzz.token_set_ratio, processor=str.casefold, score_cutoff=thr, limit=5) if len(words) >= 3 else []
        # token_set ignores order and repeats, so "5 red, 2 blue" ties with "2 red, 5 blue": near ties go to the closest in order
        m = max((c for c in top if c[1] >= top[0][1] - 5), key=lambda c: (fuzz.ratio(t.casefold(), c[0].casefold()), c[1])) if top else None
        if m and len(words & set(m[0].casefold().split())) >= cover * len(set(m[0].casefold().split())): ids.append(m[2])
        else: fab += 1  # not in bank -> fabricated, ignored as evidence
    return sorted(set(ids)), fab

def attribute(M, ids, eps=0.05, k=5):
    """Posterior over centres for a single-source leak; returns top-k, ambiguity set, and a greedy cover for mixed leaks."""
    if not ids: return dict(top=[], ambiguous=[], cover=[])
    miss = len(ids) - M[:, ids].sum(1)
    ll = miss * np.log(eps); post = np.exp(ll - ll.max()); post /= post.sum()
    order = np.argsort(-post)
    amb = [int(c) for c in order if post[c] >= 0.1 * post[order[0]]]
    rem, cover = set(ids), []
    while rem:  # greedy set cover: fewest papers explaining all matched items
        gain = M[:, list(rem)].sum(1); c = int(gain.argmax())
        if gain[c] == 0: break
        cover.append(c); rem -= {i for i in rem if M[c, i]}
    return dict(top=[(int(c), float(post[c])) for c in order[:k]], ambiguous=amb, cover=cover)
