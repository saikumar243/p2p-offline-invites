import copy
import pytest
from conftest import T0
from p2pinvite import Identity, InviteError, InviteLink, build_redemption, open_receipt, verify_link
from p2pinvite.invite import D_REDEEM_ID, D_REDEEM_KEY, canon
from p2pinvite.seal import seal
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import json, os


def test_tampered_token_rejected_by_invitee(mgr):
    link = mgr.create("c", lifetime=3600, now=T0)
    bad = InviteLink(link.inviter, dict(link.body, exp=link.body["exp"] + 10**6), link.sig, link.redeem_secret)
    with pytest.raises(InviteError) as e:
        verify_link(bad, now=T0 + 5)
    assert e.value.reason == "bad_signature"


def test_swapped_scope_rejected(mgr):
    link = mgr.create("contact", now=T0)
    bad = InviteLink(link.inviter, dict(link.body, scope="admin"), link.sig, link.redeem_secret)
    with pytest.raises(InviteError):
        verify_link(bad, now=T0 + 5)


def test_wrong_redeem_secret_rejected(mgr):
    link = mgr.create("c", now=T0)
    bad = InviteLink(link.inviter, link.body, link.sig, Ed25519PrivateKey.generate().private_bytes_raw())
    with pytest.raises(InviteError):
        verify_link(bad, now=T0 + 5)


def test_attacker_without_redeem_secret_cannot_redeem(mgr, alice, bob):
    """Attacker knows invite_id and Alice's public key but not the redeem secret."""
    link = mgr.create("c", now=T0)
    eve, fake = Identity.generate(), Ed25519PrivateKey.generate()
    body = {"v": 1, "type": "redeem", "invite_id": link.invite_id, "invitee": eve.public.to_bytes().hex(),
            "ts": T0 + 5, "nonce": os.urandom(16).hex()}
    msg = canon({"body": body, "sig_redeem": fake.sign(D_REDEEM_KEY + canon(body)).hex(),
                 "sig_invitee": eve.sign(D_REDEEM_ID + canon(body)).hex()})
    blob = seal(alice.public.dh_pub, msg, aad=bytes.fromhex(link.invite_id))
    with pytest.raises(InviteError) as e:
        mgr.process(link.invite_id, blob, now=T0 + 10)
    assert e.value.reason == "bad_signature"


def test_invitee_identity_impersonation_rejected(mgr, alice, bob):
    """Holder of the link claims to be Bob without Bob's signing key."""
    link = mgr.create("c", now=T0)
    eve = Identity.generate()
    body = {"v": 1, "type": "redeem", "invite_id": link.invite_id, "invitee": bob.public.to_bytes().hex(),
            "ts": T0 + 5, "nonce": os.urandom(16).hex()}
    rs = Ed25519PrivateKey.from_private_bytes(link.redeem_secret)
    msg = canon({"body": body, "sig_redeem": rs.sign(D_REDEEM_KEY + canon(body)).hex(),
                 "sig_invitee": eve.sign(D_REDEEM_ID + canon(body)).hex()})   # signed by Eve, not Bob
    blob = seal(alice.public.dh_pub, msg, aad=bytes.fromhex(link.invite_id))
    with pytest.raises(InviteError) as e:
        mgr.process(link.invite_id, blob, now=T0 + 10)
    assert e.value.reason == "bad_signature"


def test_forged_receipt_rejected_by_invitee(mgr, bob):
    link = mgr.create("c", now=T0)
    acc = mgr.process(link.invite_id, build_redemption(link, bob, now=T0 + 5), now=T0 + 10)
    mallory = Identity.generate()
    body = {"v": 1, "type": "accept", "invite_id": link.invite_id, "inviter": link.inviter.peer_id,
            "invitee": bob.peer_id, "scope": "c", "ts": T0 + 10}
    fake = seal(bob.public.dh_pub, canon({"body": body, "sig": mallory.sign(b"x").hex()}),
                aad=bytes.fromhex(link.invite_id))
    with pytest.raises(InviteError):
        open_receipt(link, bob, fake)
    open_receipt(link, bob, acc.receipt_blob)       # genuine one still verifies


def test_receipt_for_other_invitee_rejected(mgr, bob):
    link = mgr.create("c", now=T0)
    acc = mgr.process(link.invite_id, build_redemption(link, bob, now=T0 + 5), now=T0 + 10)
    with pytest.raises(InviteError):
        open_receipt(link, Identity.generate(), acc.receipt_blob)


def test_garbage_link_rejected():
    for s in ("", "hello", "p2pinvite1:@@@", "p2pinvite1:" + "A" * 20):
        with pytest.raises(InviteError):
            InviteLink.decode(s)
