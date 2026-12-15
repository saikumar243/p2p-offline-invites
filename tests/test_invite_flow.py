from conftest import HOUR, T0
from p2pinvite import InviteLink, build_redemption, box_id, open_receipt


def test_end_to_end_offline(mgr, alice, bob, mailbox):
    link = mgr.create("contact", now=T0)
    # link travels out of band as text
    link = InviteLink.decode(link.encode())
    # Bob redeems 1h later while Alice is offline
    mailbox.put(box_id("req", link.invite_id), build_redemption(link, bob, now=T0 + HOUR))
    # Alice comes online 5h later
    res = mgr.poll(mailbox, now=T0 + 5 * HOUR)
    assert len(res) == 1 and res[0][1].invitee.peer_id == bob.peer_id
    # Bob fetches the receipt 6h later
    (blob,) = mailbox.get_all(box_id("rcpt", link.invite_id))
    r = open_receipt(link, bob, blob)
    assert r.inviter == alice.peer_id and r.invitee == bob.peer_id and r.scope == "contact"


def test_mailbox_ids_unlinkable_to_identities(mgr, alice, bob):
    l1, l2 = mgr.create("a", now=T0), mgr.create("a", now=T0)
    ids = {box_id("req", l1.invite_id), box_id("req", l2.invite_id), box_id("rcpt", l1.invite_id)}
    assert len(ids) == 3
    assert alice.peer_id not in "".join(ids)


def test_bound_invite_rejects_other_identity(mgr, alice, bob, mailbox):
    from p2pinvite import Identity, InviteError
    import pytest
    link = mgr.create("contact", bind=bob.peer_id, now=T0)
    eve = Identity.generate()
    with pytest.raises(InviteError) as e:
        mgr.process(link.invite_id, build_redemption(link, eve, now=T0 + 10), now=T0 + 20)
    assert e.value.reason == "wrong_invitee"
    mgr.process(link.invite_id, build_redemption(link, bob, now=T0 + 10), now=T0 + 20)  # bob ok
