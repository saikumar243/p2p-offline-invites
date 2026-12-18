import itertools
import os
import pytest
from p2pinvite import shamir


def test_any_k_of_n_recovers():
    s = os.urandom(32)
    shares = shamir.split(s, 3, 5)
    for combo in itertools.combinations(shares, 3):
        assert shamir.combine(list(combo)) == s


def test_fewer_than_k_refused_and_gives_no_secret():
    s = os.urandom(32)
    shares = shamir.split(s, 3, 5)
    with pytest.raises(shamir.ShareError):
        shamir.combine(shares[:2])


def test_tampered_share_gives_wrong_secret_not_the_real_one():
    s = os.urandom(32)
    sh = shamir.split(s, 2, 3)
    pre, k, x, y = sh[0].split(":")
    bad = ":".join([pre, k, x, f"{(int(y, 16) + 1):x}"])
    try:
        assert shamir.combine([bad, sh[1]]) != s
    except shamir.ShareError:
        pass


def test_rejects_duplicates_mixed_and_malformed():
    a, b = shamir.split(os.urandom(32), 2, 3), shamir.split(os.urandom(32), 3, 3)
    with pytest.raises(shamir.ShareError):
        shamir.combine([a[0], a[0]])
    with pytest.raises(shamir.ShareError):
        shamir.combine([a[0], b[1]])
    for bad in ("", "junk", "p2pshare1:2:0:ff", "p2pshare1:2:1:zz"):
        with pytest.raises(shamir.ShareError):
            shamir.combine([bad, a[1]])
    for k, n in ((1, 3), (4, 3), (2, 300)):
        with pytest.raises(shamir.ShareError):
            shamir.split(os.urandom(32), k, n)
