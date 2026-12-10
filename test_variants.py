"""Run: python test_variants.py   (or pytest). Prints measured 1-question attribution under tampering."""
import random
from ghost import make_bank, make_papers, incidence, attribute
from variants import apply_variant, decode_variant, combine_scores, order_signature, ZW_ALL, C2L, N_ZW, N_HG, N_WS

SECRET = b"test-secret"
_bank = _papers = None
def data():
    global _bank, _papers
    if _bank is None: _bank = make_bank(); _papers = make_papers(_bank)
    return _bank, _papers

CLAUSES = ["Calculate the expected value", "find the variance of the sample", "Show that the series converges",
           "assume the given matrix is large", "use the small angle approximation", "obtain the roots of the polynomial",
           "estimate the error bound", "prove the lemma for all n", "choose a suitable basis and list the vectors",
           "explain why the result holds at the end", "begin with the initial value", "determine the constant"]
def natural(r): return ", then ".join(r.sample(CLAUSES, 5)) + " ."

# tampering models
strip_zw = lambda t: t.translate({ord(c): None for c in ZW_ALL})
collapse = lambda t: " ".join(t.split())
retype = lambda t: collapse(strip_zw(t).translate({ord(k): v for k, v in C2L.items()}))  # attacker retypes: only words survive
def mixcase(t, r=random.Random(5)): return "".join(c.upper() if r.random() < .5 else c.lower() for c in t)
TAMPER = [("untouched", lambda t: t), ("mixed casing", mixcase), ("zero-width stripped", strip_zw),
          ("ZW stripped + spaces collapsed", lambda t: collapse(strip_zw(t))), ("retyped (words only)", retype)]

def measure(texts_cands, trials=300, seed=11):
    """texts_cands() -> (text, true_centre, candidates). Returns {tamper: (top1 accuracy, mean 1/len(candidates))}."""
    res = {}
    for name, f in TAMPER:
        r = random.Random(seed); hit = base = 0
        for _ in range(trials):
            q, c, cand = texts_cands(r)
            sc = decode_variant(f(apply_variant(q, c, SECRET)), SECRET, cand)
            hit += max(sc, key=sc.get) == c; base += 1 / len(cand)
        res[name] = (hit / trials, base / trials)
    return res

def synthetic(r):
    bank, papers = data(); c = r.randrange(500); q = r.choice(papers[c])
    return bank[q]["text"], c, [k for k in range(500) if q in papers[k]]
def natural_case(r):
    c = r.randrange(500); cand = r.sample([k for k in range(500) if k != c], 14) + [c]
    return natural(r), c, cand

def test_500_distinct_variants():
    bank, _ = data(); q = bank[0]["text"]
    vs = [apply_variant(q, c, SECRET) for c in range(500)]
    assert len(set(vs)) == 500 and apply_variant(q, 3, SECRET) == vs[3]          # distinct + deterministic
    assert apply_variant(q, 3, b"other") != vs[3]                                 # secret-dependent
    sc = decode_variant(vs[123], SECRET, range(500)); assert max(sc, key=sc.get) == 123
    nbits = N_ZW * 2 + N_HG + N_WS; assert nbits >= 24
    print(f"500 distinct variants of one question; {nbits} independent bits (zw {N_ZW*2}, homoglyph {N_HG}, whitespace {N_WS}) + synonyms")

def test_visible_text_unchanged():
    bank, _ = data(); q = bank[1]["text"]; v = apply_variant(q, 9, SECRET)
    assert " ".join(strip_zw(v).translate({ord(k): ord(x) for k, x in C2L.items()}).split()) == q
    print("variant renders identically to the original once invisible marks are normalised")

def test_attribution_under_tampering():
    syn = measure(synthetic); nat = measure(natural_case)
    print("\n1-question leak, top-1 among the centres sharing it (synthetic bank text, ~15 candidates, 300 trials)")
    for k, (a, b) in syn.items(): print(f"  {k:32s} {a:6.1%}   (set-overlap-only baseline {b:.1%})")
    print("same on natural-language questions with synonym-table words (15 random candidates)")
    for k, (a, b) in nat.items(): print(f"  {k:32s} {a:6.1%}   (baseline {b:.1%})")
    assert syn["untouched"][0] == 1.0 and nat["untouched"][0] == 1.0
    assert syn["mixed casing"][0] == 1.0
    assert syn["zero-width stripped"][0] >= 0.9 > 3 * syn["zero-width stripped"][1]  # clearly beats 1/15 ~ 7%
    assert syn["ZW stripped + spaces collapsed"][0] >= 0.9                           # homoglyphs still carry it
    assert nat["retyped (words only)"][0] > 2 * nat["retyped (words only)"][1]       # synonyms alone still help
    print("  NOTE: retyped synthetic text has no synonym-table words, so it falls back to the set-overlap baseline.")

def test_edited_text_with_bank_question():
    """Leaker adds a question number, makes a typo, drops a word. API passes question= (the fuzzy-matched bank text)."""
    def typo(t): w = t.split(" "); i = max(range(len(w)), key=lambda k: len(w[k])); w[i] = w[i][:-1] + "z"; return " ".join(w)
    def drop(t): w = t.split(" "); del w[len(w) // 2]; return " ".join(w)
    edits = [("'Q17.' prefix added", lambda t: "Q17. " + t), ("one typo + ZW stripped", lambda t: typo(strip_zw(t))),
             ("one word dropped + ZW stripped", lambda t: drop(strip_zw(t))),
             ("retyped + typo + word dropped", lambda t: drop(typo(retype(t))))]
    print(chr(10) + "edited leaks, synthetic bank, question= supplied")
    for name, f in edits:
        r = random.Random(4); hit = 0
        for _ in range(200):
            q, c, cand = synthetic(r)
            sc = decode_variant(f(apply_variant(q, c, SECRET)), SECRET, cand, question=q); hit += max(sc, key=sc.get) == c
        print(f"  {name:32s} {hit/200:6.1%}")
        if not name.startswith("retyped"): assert hit / 200 >= 0.9, name

def test_combine_and_order():
    bank, papers = data(); M = incidence(papers); r = random.Random(2)
    c = 77; q = papers[c][0]; cand = [k for k in range(500) if q in papers[k]]
    sc = decode_variant(strip_zw(apply_variant(bank[q]["text"], c, SECRET)), SECRET, cand)
    post = attribute(M, [q], k=len(cand))["top"]                                     # list of (centre, p) from ghost
    comb = combine_scores(post, sc); assert max(comb, key=comb.get) == c and abs(sum(comb.values()) - 1) < 1e-9
    assert comb[c] > 0.99
    ids = [papers[c][i] for i in sorted(r.sample(range(90), 6))]                      # leak 6 questions in paper order
    o = order_signature(papers, ids); assert o[c] == max(o.values()) or o[c] > sorted(o.values())[-20]
    assert order_signature(papers, ids[:1])[c] == 0
    print(f"combine: variant evidence lifts true centre to {comb[c]:.4f} from {1/len(cand):.3f}; order_signature ok")

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"): f()
    print("ALL OK")
