import os
import pytest
from cryptography.exceptions import InvalidTag
from ghost import shamir_split, shamir_join, P
from timelock import BeaconSim, timelock_wrap, timelock_open, lock_shares, open_combined

def setup():
    now = [0]; b = BeaconSim(lambda: now[0], period=30); R = 10  # opens at t=300
    master = int.from_bytes(os.urandom(32), "big") % P
    return now, b, R, master, shamir_split(master)

def test_open_before_fails_after_works():
    now, b, R, _, _ = setup(); ct = timelock_wrap(b"secret", R, b)
    now[0] = 299
    with pytest.raises(PermissionError): timelock_open(ct, R, b)
    now[0] = 300; assert timelock_open(ct, R, b) == b"secret"
    assert b.round_at(300) == 10 and b.round_at(299) == 9

def test_wrong_round_fails():
    now, b, R, _, _ = setup(); ct = timelock_wrap(b"x", R, b); now[0] = 10_000
    with pytest.raises(InvalidTag): timelock_open(ct, R + 1, b)

def test_three_shares_without_beacon_cannot_open():
    now, b, R, master, shares = setup(); locked = lock_shares(shares, R, b)
    assert shamir_join(shares[:3]) == master  # trustees' raw shares WOULD open it; they only hold locked ones
    now[0] = 299
    with pytest.raises(PermissionError): open_combined(locked[:3], R, b)

def test_beacon_without_three_shares_cannot_open():
    now, b, R, master, shares = setup(); locked = lock_shares(shares, R, b); now[0] = 300
    assert open_combined(locked[1:4], R, b) == master  # both conditions met
    assert open_combined(locked[:2], R, b) != master   # beacon present, only 2 shares

if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
