import random, time
from ghost import *

t0 = time.time()
bank = make_bank(); papers = make_papers(bank)
lo, hi = check_papers(bank, papers)
print(f"{len(papers)} distinct valid papers in {time.time()-t0:.1f}s, difficulty sum {lo}-{hi}")
sc = irt_scores(bank, papers); spread = sc.max(0) - sc.min(0)
print("IRT expected-mark spread across papers at theta -1/0/+1:", np.round(spread, 2), "marks")

# commitment
leaves = [paper_hash(c, p) for c, p in enumerate(papers)]; lv = merkle(leaves); root = lv[-1][0]
assert all(verify_proof(leaves[c], proof(lv, c), root) for c in (0, 7, 499))
tampered = paper_hash(7, papers[8]); assert not verify_proof(tampered, proof(lv, 7), root)
print("merkle ok, tamper detected")

# release
master = int.from_bytes(os.urandom(32), "big") % P
shares = shamir_split(master); now = [0]; T = 1000
tr = [Trustee(s, T, lambda: now[0]) for s in shares]
sealed = [seal(master, c, c, papers[c]) for c in range(N_CENTRES)]
try: tr[0].release(); raise SystemExit("FAIL early release")
except PermissionError: print("early release blocked")
now[0] = 1000
m2 = shamir_join([t.release() for t in tr[1:4]]); assert m2 == master
assert shamir_join([t.release() for t in tr[:2]]) != master  # 2 shares insufficient
creds = [os.urandom(32) for _ in range(N_CENTRES)]
tok = release_token(m2, 42, 42, T, creds[42]); print("token bytes:", len(tok)); assert len(tok) <= 200
assert open_token(tok, signer_pub(master), sealed[42], now[0], creds[42]) == papers[42]
try: open_token(tok[:-1] + bytes([tok[-1] ^ 1]), signer_pub(master), sealed[42], now[0], creds[42]); raise SystemExit("FAIL forged")
except Exception as e: assert "FAIL" not in str(e)
try: open_token(tok, signer_pub(master), sealed[43], now[0], creds[42]); raise SystemExit("FAIL swap")
except Exception as e: assert "FAIL" not in str(e)
try: open_token(tok, signer_pub(master), sealed[42], now[0], creds[43]); raise SystemExit("FAIL stolen token")
except Exception as e: assert "FAIL" not in str(e)
try: open_token(tok, signer_pub(master), sealed[42], 5, creds[42]); raise SystemExit("FAIL early")
except PermissionError: pass
log = AuditLog()
for ev in ({"e": "approve", "t": 1}, {"e": "approve", "t": 2}, {"e": "release", "c": 42}): log.add(ev)
assert log.verify(); log.e[1] = ({"e": "approve", "t": 9}, log.e[1][1]); assert not log.verify()
print("stolen token without centre credential fails; audit-log tamper detected")
print("release ok: 3-of-5, time gate, forged/swapped token rejected")

# attribution simulator
M, texts, r = incidence(papers), [q["text"] for q in bank], random.Random(3)
def alter(t):
    w = t.split()
    for _ in range(2): w[r.randrange(len(w))] = r.choice(WORDS) + "99"
    return " ".join(w)
for k in (1, 2, 3, 5, 10):
    hit1 = hit3 = n = 0
    for _ in range(200):
        c = r.randrange(N_CENTRES); items = [texts[i] for i in r.sample(papers[c], k)]
        items = [alter(t) if r.random() < .5 else t for t in items] + ["totally fabricated question zzz"] * 2
        ids, fab = match_items(texts, items); a = attribute(M, ids); n += 1
        top = [x[0] for x in a["top"]]; hit1 += top[:1] == [c]; hit3 += c in top[:3]
    print(f"leak of {k:2d} items (50% altered, +2 fabricated): top1 {hit1/n:.0%} top3 {hit3/n:.0%}")
c1, c2 = 10, 300; ids = sorted(set(r.sample(papers[c1], 6) + r.sample(papers[c2], 6)))
print("mixed leak cover:", attribute(M, ids)["cover"], "(truth", [c1, c2], ")")
