"""SIMULATION of a drand-style time-lock (NOT real drand / tlock).

Closes the "3 trustees collude early" gap: each Shamir share is wrapped under a
beacon round R. Even 3 colluding trustees hold only ciphertexts until the beacon
publishes round R's secret, so release needs BOTH (>=3 shares) AND (beacon round >= R).

Real deployment: drand quicknet + tlock (BLS12-381 identity-based encryption). The
encryptor needs only the beacon's PUBLIC key and a round number; the round's BLS
signature (published at that round time) is the IBE decryption key. No party holds
the secret early. Trust added: the beacon threshold group (honest majority) must not
sign round R early, and must stay live (else release is delayed = DoS, not leak).
Here a seeded HMAC stands in for the BLS signature; `_lock_key` plays the role of the
public-key-only IBE encrypt side and must be treated as sealed in this simulation.
Only dependency: cryptography (+ ghost.py for Shamir).
"""
import hashlib, hmac, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from ghost import shamir_join, shamir_split, P


class BeaconSim:
    """Publishes a per-round secret only once clock() >= round time. round = int(t // period)."""
    def __init__(self, clock, period=30, seed=None):
        self.clock, self.period, self._seed = clock, period, seed or os.urandom(32)

    def round_at(self, t): return int(t // self.period)

    def _secret(self, rnd): return hmac.new(self._seed, b"round%d" % rnd, hashlib.sha256).digest()

    def round_secret(self, rnd):
        if self.clock() < rnd * self.period: raise PermissionError(f"beacon round {rnd} not yet published")
        return self._secret(rnd)

    def _lock_key(self, rnd):  # simulation stand-in for encrypt-to-future-round (a real beacon needs only the public key)
        return self._secret(rnd)


def _k(secret, rnd): return HKDF(hashes.SHA256(), 32, None, b"timelock%d" % rnd).derive(secret)


def timelock_wrap(data, rnd, beacon):
    nonce = os.urandom(12)
    return nonce + AESGCM(_k(beacon._lock_key(rnd), rnd)).encrypt(nonce, data, b"R%d" % rnd)


def timelock_open(ct, rnd, beacon):
    """Raises PermissionError before round rnd; cryptography InvalidTag if wrong round."""
    return AESGCM(_k(beacon.round_secret(rnd), rnd)).decrypt(ct[:12], ct[12:], b"R%d" % rnd)


# ---- combined: 3-of-5 Shamir AND time-lock ----
def lock_shares(shares, rnd, beacon):
    """Wrap each (x, y) share under round rnd. Distribute these, not raw shares."""
    return [timelock_wrap(x.to_bytes(2, "big") + y.to_bytes(32, "big"), rnd, beacon) for x, y in shares]


def open_combined(locked, rnd, beacon):
    """Unwrap >=3 locked shares (needs the beacon) then Shamir-join. Returns master int."""
    sh = []
    for ct in locked:
        b = timelock_open(ct, rnd, beacon)
        sh.append((int.from_bytes(b[:2], "big"), int.from_bytes(b[2:], "big")))
    return shamir_join(sh)
