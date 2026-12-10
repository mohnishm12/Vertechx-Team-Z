"""Offline centre tool: NO network needed.
usage: python unlock.py bundle.json "<SMS text>" credential.txt <published root>
bundle.json comes from GET /centre/<n>/bundle (downloaded days ahead); credential.txt holds the centre's 64 hex chars.
"""
import base64, json, sys, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from ghost import open_token, paper_hash, verify_proof

def unlock(bundle, sms, cred_hex, root_hex, now=None):
    """root_hex comes from OUTSIDE the server (printed notice, newspaper): a swapped bundle fails here."""
    leaf = paper_hash(bundle["centre"], bytes.fromhex(bundle["sealed_hex"]))
    if not verify_proof(leaf, [(bytes.fromhex(p["sibling"]), int(p["right"])) for p in bundle["proof"]], bytes.fromhex(root_hex.strip())):
        raise ValueError("bundle does not match the published commitment")
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(bundle["pubkey_hex"]))
    return open_token(base64.b64decode(sms.strip(), validate=True), pub, bytes.fromhex(bundle["sealed_hex"]),
                      time.time() if now is None else now, bytes.fromhex(cred_hex.strip()), bundle["centre"])

if __name__ == "__main__":
    if len(sys.argv) != 5: sys.exit(__doc__)
    with open(sys.argv[1]) as b, open(sys.argv[3]) as k: bundle, cred = json.load(b), k.read()
    try: paper = unlock(bundle, sys.argv[2], cred, sys.argv[4])
    except Exception: sys.exit("REFUSED: wrong centre, wrong credential, altered message or paper, or too early.")
    sys.stdout.reconfigure(encoding="utf-8")
    for n, q in enumerate(paper, 1): print(f"{n}. {q}")
