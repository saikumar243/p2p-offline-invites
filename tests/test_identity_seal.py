import pytest
from p2pinvite import Identity, PublicIdentity
from p2pinvite.seal import SealError, seal, unseal


def test_peer_id_is_self_certifying():
    a = Identity.generate()
    assert PublicIdentity.from_bytes(a.public.to_bytes()).peer_id == a.peer_id
    assert Identity.generate().peer_id != a.peer_id


def test_sign_verify_and_tamper():
    a = Identity.generate()
    sig = a.sign(b"msg")
    assert a.public.verify(sig, b"msg") and not a.public.verify(sig, b"msG")
    assert not Identity.generate().public.verify(sig, b"msg")


def test_seal_roundtrip_and_failures():
    r = Identity.generate()
    blob = seal(r.public.dh_pub, b"secret", aad=b"x")
    assert unseal(r.dh_sk, blob, aad=b"x") == b"secret"
    with pytest.raises(SealError):
        unseal(Identity.generate().dh_sk, blob, aad=b"x")      # wrong recipient
    with pytest.raises(SealError):
        unseal(r.dh_sk, blob, aad=b"y")                         # wrong context
    bad = bytearray(blob); bad[-1] ^= 1
    with pytest.raises(SealError):
        unseal(r.dh_sk, bytes(bad))                             # tamper
