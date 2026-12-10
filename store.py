"""Secrets at rest: ceremony output locked to each holder's public key, server state encrypted so restarts survive.

Each holder (trustee1..5, registrar, investigator) runs once on their OWN machine:
    python store.py keygen trustee1          -> trustee1.key (private, never leaves) and prints the public key
The organiser puts the public keys in pubkeys.json. After the ceremony a holder opens their file with:
    python store.py open trustee1.key trustee1.sealed
"""
import json, os, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HOLDERS = [f"trustee{i}" for i in range(1, 6)] + ["registrar", "investigator"]

def _kdf(shared): return HKDF(hashes.SHA256(), 32, None, b"ghost-paper-box").derive(shared)

def lock_to(pub_hex, data):
    eph = X25519PrivateKey.generate()
    key = _kdf(eph.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))))
    nonce = os.urandom(12)
    return eph.public_key().public_bytes_raw() + nonce + AESGCM(key).encrypt(nonce, data, None)

def unlock_with(priv_hex, blob):
    key = _kdf(X25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex)).exchange(X25519PublicKey.from_public_bytes(blob[:32])))
    return AESGCM(key).decrypt(blob[32:44], blob[44:], None)

def save_state(path, key_hex, state):
    nonce = os.urandom(12)
    with open(path + ".tmp", "wb") as f: f.write(nonce + AESGCM(bytes.fromhex(key_hex)).encrypt(nonce, json.dumps(state).encode(), b"state"))
    os.replace(path + ".tmp", path)

def load_state(path, key_hex):
    with open(path, "rb") as f: blob = f.read()
    return json.loads(AESGCM(bytes.fromhex(key_hex)).decrypt(blob[:12], blob[12:], b"state"))

if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "keygen":
        k = X25519PrivateKey.generate()
        with open(sys.argv[2] + ".key", "x") as f: f.write(k.private_bytes_raw().hex())
        print(k.public_key().public_bytes_raw().hex())
    elif len(sys.argv) == 4 and sys.argv[1] == "open":
        with open(sys.argv[2]) as k, open(sys.argv[3], "rb") as b: print(unlock_with(k.read().strip(), b.read()).decode())
    else: sys.exit(__doc__)
