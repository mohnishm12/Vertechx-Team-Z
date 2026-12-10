"""Ghost Paper per-centre question variants: invisible marks so ONE leaked question still identifies the paper.

Channels (all positions HMAC-chosen per question, all symbols HMAC(secret, centre|question) per centre):
  zw : zero-width char (none/ZWSP/ZWNJ/ZWJ) glued to 8 words                -> 16 bits  (dies if ZW stripped)
  hg : Latin->Cyrillic lookalike at 12 letters (swap or not)                -> 12 bits  (dies if retyped / NFKC-ish clean)
  ws : single vs double space at 8 word gaps                                ->  8 bits  (dies if whitespace collapsed)
  syn: word-level synonym pick from a tiny table (needs table words in text) -> 1 bit per table word (survives retyping)
apply_variant() whitespace-normalises its input (multi-line questions get flattened).

Copy layer (added in the browser after unlock, one per screen or print): WORD JOINER / INVISIBLE SEPARATOR glued to 12
HMAC-chosen words -> 24 bits per question, keyed on (centre, copy). It names the copy (device, time), not just the centre.
"""
import functools, hashlib, hmac, math, re
from difflib import SequenceMatcher
import numpy as np

ZW = "​‌‍"                  # symbols 1,2,3 (0 = nothing)
CP = "\u2060\u2063"           # copy-layer symbols: bit 0 = WORD JOINER, bit 1 = INVISIBLE SEPARATOR
ZW_ALL = ZW + "\u2060\ufeff\u2061\u2062\u2063\u2064"   # everything we strip when canonicalising
LAT, CYR = "aeocpxy", "аеосрху"
L2C = {**dict(zip(LAT, CYR)), **dict(zip(LAT.upper(), CYR.upper()))}
C2L = {v: k for k, v in L2C.items()}
SYN = dict([("calculate", "compute"), ("find", "determine"), ("show", "demonstrate"), ("large", "big"),
            ("small", "little"), ("begin", "start"), ("end", "finish"), ("use", "employ"), ("obtain", "get"),
            ("assume", "suppose"), ("given", "provided"), ("explain", "describe"), ("estimate", "approximate"),
            ("prove", "establish"), ("list", "enumerate"), ("choose", "select")])
B2A, A2B = SYN, {v: k for k, v in SYN.items()}
N_ZW, N_HG, N_WS, N_CP = 8, 12, 8, 12
_P = re.compile(r"([^\w]*)(.*?)([^\w]*)", re.S)   # lead punctuation, core word, trailing punctuation


def _b(x): return x if isinstance(x, bytes) else str(x).encode()
def _clean(t): return t.translate({ord(c): None for c in ZW_ALL}).translate({ord(k): v for k, v in C2L.items()})

normalise = _clean   # public: run on leaked text BEFORE ghost.match_items, else the homoglyphs spoil fuzzy matching

def _canon_words(t):
    """Attacker-invariant form: no ZW, Latin letters, single spaces, casefolded, synonyms mapped to base."""
    out = []
    for w in _clean(t).split():
        a, core, z = _P.fullmatch(w).groups(); core = core.casefold()
        out.append(a.casefold() + A2B.get(core, core) + z.casefold())
    return out

def _hm(secret, *parts): return hmac.digest(_b(secret), "|".join(map(str, parts)).encode(), "sha256")  # one-shot C path

def _symbols(secret, centre, canon, tag, n, mod):
    """n symbols in [0,mod) for this centre (mod must divide 256, n<=32)."""
    return [x % mod for x in _hm(secret, "sym", centre, canon, tag)[:n]]

def _pick(secret, canon, tag, items, k):
    """k items chosen by HMAC rank; centre-independent so the decoder knows where to look."""
    r = sorted(range(len(items)), key=lambda i: _hm(secret, "pos", canon, tag, i))[:k]
    return [items[i] for i in sorted(r)]

def _core(w): return _P.fullmatch(w).group(2)

def _plan(secret, cw): return _plan_t(secret, tuple(cw))

@functools.lru_cache(maxsize=8192)  # centre-independent, so each bank question is planned once, not once per paper
def _plan_t(secret, cw):
    canon, n = " ".join(cw), len(cw)
    syn = [i for i, w in enumerate(cw) if _core(w) in B2A][:32]
    hg = [(i, j) for i, w in enumerate(cw) if i not in syn for j, ch in enumerate(w) if ch in LAT]
    return canon, dict(zw=_pick(secret, canon, "zw", list(range(n)), N_ZW),
                       hg=_pick(secret, canon, "hg", hg, N_HG),
                       ws=_pick(secret, canon, "ws", list(range(n - 1)), N_WS), syn=syn)

def _codes(secret, centre, canon, pl):
    return dict(zw=_symbols(secret, centre, canon, "zw", len(pl["zw"]), 4),
                hg=_symbols(secret, centre, canon, "hg", len(pl["hg"]), 2),
                ws=_symbols(secret, centre, canon, "ws", len(pl["ws"]), 2),
                syn=_symbols(secret, centre, canon, "syn", len(pl["syn"]), 2))


def apply_variant(text, centre_id, secret):
    """Deterministic invisible variant of `text` for this centre."""
    cw = _canon_words(text); canon, pl = _plan(secret, cw); cd = _codes(secret, centre_id, canon, pl)
    ow = _clean(text).split()
    for i, bit in zip(pl["syn"], cd["syn"]):                      # word-level channel
        a, core, z = _P.fullmatch(ow[i]).groups(); base = A2B.get(core.casefold(), core.casefold())
        new = B2A[base] if bit else base
        ow[i] = a + (new.capitalize() if core[:1].isupper() else new) + z
    for (i, j), bit in zip(pl["hg"], cd["hg"]):                   # homoglyph channel
        if bit and len(ow[i]) == len(cw[i]): ow[i] = ow[i][:j] + L2C[ow[i][j]] + ow[i][j + 1:]
    for i, s in zip(pl["zw"], cd["zw"]):                          # zero-width channel
        if s: ow[i] += ZW[s - 1]
    dbl = {g for g, bit in zip(pl["ws"], cd["ws"]) if bit}        # whitespace channel
    return "".join(w + ("  " if k in dbl else " ") for k, w in enumerate(ow)).rstrip()


def _observe(text, cw, pl):
    """What the (possibly tampered) leaked text shows on each channel; None = unreadable. Plus an 'alive' flag.
    Words are aligned to the original with difflib, so an added "Q17." prefix, a dropped word or a typo costs only that word."""
    raw = [w for w in text.split() if _clean(w)]
    cl = _clean(text).split()
    at = {}                                                      # original word index -> leaked word index
    for _, i1, i2, j1, j2 in SequenceMatcher(None, cw, _canon_words(text), autojunk=False).get_opcodes():
        if i2 - i1 == j2 - j1: at.update(zip(range(i1, i2), range(j1, j2)))
    gaps = re.split(r"(\s+)", _clean(text).replace(chr(160), " ").strip())[1::2]
    ob = dict(zw=[next((k + 1 for k, c in enumerate(ZW) if c in raw[at[i]]), 0) if i in at else None for i in pl["zw"]],
              ws=[int(len(gaps[at[g]]) >= 2) if g in at and at.get(g + 1) == at[g] + 1 else None for g in pl["ws"]],
              hg=[], syn=[])
    for i, j in pl["hg"]:
        w = raw[at[i]].translate({ord(c): None for c in ZW_ALL}) if i in at else ""
        ob["hg"].append(int(w[j] in C2L) if len(w) == len(cw[i]) else None)
    for i in pl["syn"]:
        c = _core(cl[at[i]]).casefold() if i in at else ""
        ob["syn"].append(1 if c in A2B else 0 if c in B2A else None)
    alive = {ch: any(o is not None for o in v) if ch == "syn" else any(v) for ch, v in ob.items()}
    return ob, alive


def decode_variant(text, secret, candidate_centres, question=None):
    """centre -> log-likelihood that `text` came from that centre's copy (higher = better; compare, don't sum across questions
    without adding). A channel that shows no marks at all (stripped / retyped) is skipped, not counted as evidence.
    `question`: the bank's original text. ALWAYS pass it when known: marks are keyed on the question, so without it
    any typo / extra / missing word in `text` makes the score meaningless."""
    cw = _canon_words(question if question is not None else text); canon, pl = _plan(secret, cw)
    ob, alive = _observe(text, cw, pl); m = dict(zw=4, hg=2, ws=2, syn=2); out = {}
    for c in candidate_centres:
        cd, ll = _codes(secret, c, canon, pl), 0.0
        for ch in ob:
            if not alive[ch]: continue
            for o, e in zip(ob[ch], cd[ch]):
                if o is not None: ll += math.log(0.95) if o == e else math.log(0.05 / (m[ch] - 1))
        out[c] = ll
    return out


def combine_scores(set_posterior, variant_scores, weight=1.0):
    """Bayes-combine set-overlap posterior (dict centre->p, [(centre,p)] list e.g. ghost.attribute()['top'], or array indexed
    by centre) with decode_variant log-likelihoods. Returns dict centre->posterior over the centres in variant_scores
    (the candidate set); centres the set evidence rules out keep ~0 weight (1e-12 floor)."""
    if isinstance(set_posterior, (list, tuple)) and set_posterior and isinstance(set_posterior[0], (tuple, list)):
        set_posterior = dict(set_posterior)
    p = (lambda c: set_posterior.get(c, 0.0)) if isinstance(set_posterior, dict) else (lambda c: float(set_posterior[c]))
    cs = list(variant_scores)
    lp = np.array([math.log(max(p(c), 1e-12)) + weight * variant_scores[c] for c in cs])
    lp = np.exp(lp - lp.max()); lp /= lp.sum()
    return {c: float(x) for c, x in zip(cs, lp)}


def order_signature(papers, ids, candidates=None):
    """Question-order evidence: `ids` = leaked bank ids in the order the leaker listed them. Per candidate paper, sum over id
    pairs of log(P(order|source)/0.5): +0.59 if the paper lists them in the same relative order, -1.61 if not.
    Needs >= 2 leaked ids (single question -> all 0). Add to decode_variant scores before combine_scores."""
    out = {}
    for c in (range(len(papers)) if candidates is None else candidates):
        pos = {q: i for i, q in enumerate(papers[c])}; s = 0.0
        pr = [pos[q] for q in ids if q in pos]
        for a in range(len(pr)):
            for b in range(a + 1, len(pr)): s += math.log(0.9 / 0.5) if pr[a] < pr[b] else math.log(0.1 / 0.5)
        out[c] = s
    return out


def mark_fit(text, secret, centre, question):
    """(matching symbols, readable symbols) between the leaked text and this centre's copy. Random or forged noise fits ~40%."""
    cw = _canon_words(question); canon, pl = _plan(secret, cw)
    ob, alive = _observe(text, cw, pl); cd = _codes(secret, centre, canon, pl)
    pairs = [(o, e) for ch in ob if alive[ch] for o, e in zip(ob[ch], cd[ch]) if o is not None]
    return sum(o == e for o, e in pairs), len(pairs)


# ---------- copy layer: which screen or printout a leak came from ----------
def _align(text, cw):
    """Leaked words (raw, with invisible marks) and a map original word index -> leaked word index (difflib)."""
    raw = [w for w in text.split() if _clean(w)]
    at = {}
    for _, i1, i2, j1, j2 in SequenceMatcher(None, cw, _canon_words(text), autojunk=False).get_opcodes():
        if i2 - i1 == j2 - j1: at.update(zip(range(i1, i2), range(j1, j2)))
    return raw, at

def _copy_pos(secret, canon, n): return _pick(secret, canon, "cp", list(range(n)), min(N_CP, n))
def _copy_syms(secret, centre, copy, canon, n): return [x % 4 for x in _hm(secret, "cpsym", centre, copy, canon)[:n]]

def copy_plan(secret, centre, copy, question):
    """[[word index, symbol 1-3], ...] the browser applies to this question for this copy. Positions are the same for every
    centre and copy (the decoder must know where to look); the symbols need the secret, so nobody can forge another copy."""
    cw = _canon_words(question); canon = " ".join(cw); pos = _copy_pos(secret, canon, len(cw))
    return [[i, sym] for i, sym in zip(pos, _copy_syms(secret, centre, copy, canon, len(pos))) if sym]

def apply_copy(text, plan):
    """Python twin of the browser's applyCopy (tests and demo.py). Words are split on spaces, kept exactly."""
    parts = re.split(r"( +)", text)
    for i, sym in plan:
        if 2 * i < len(parts): parts[2 * i] += (CP[0] if sym & 1 else "") + (CP[1] if sym & 2 else "")
    return "".join(parts)

@functools.lru_cache(maxsize=4096)  # ponytail: one alignment per leaked line, reused for every candidate copy
def _copy_read(text, secret, question):
    cw = _canon_words(question); canon = " ".join(cw)
    return (canon, _copy_pos(secret, canon, len(cw))) + _align(text, cw)

def copy_fit(text, secret, centre, copy, question):
    """(matching, readable, alive) for this copy's marks in a leaked line. alive=False: no copy marks at all (retyped,
    photographed, or opened offline with no copy registered), so the line says nothing about the copy either way."""
    canon, pos, raw, at = _copy_read(text, secret, question)
    syms = _copy_syms(secret, centre, copy, canon, len(pos))
    alive = any(ch in text for ch in CP); right = seen = 0
    if alive:
        for i, sym in zip(pos, syms):
            if i not in at: continue
            w = raw[at[i]]; seen += 1; right += ((CP[0] in w) | ((CP[1] in w) << 1)) == sym
    return right, seen, alive
