import os
from conftest import HOUR, T0
from p2pinvite import InviteError, Mailbox, box_id, build_redemption, open_receipt


class Hostile(Mailbox):
    """Duplicates everything on read and prepends junk."""
    def get_all(self, bid):
        real = super().get_all(bid)
        return [os.urandom(200), b"", *real, *real, *real]


def test_duplicates_and_junk_yield_exactly_one_acceptance(mgr, bob):
    mb = Hostile(clock=lambda: T0)
    link = mgr.create("c", now=T0)
    mb.put(box_id("req", link.invite_id), build_redemption(link, bob, now=T0 + 5))
    res = mgr.poll(mb, now=T0 + 10)
    accepted = [r for _, r in res if not isinstance(r, InviteError)]
    assert len(accepted) == 1
    assert mgr.poll(mb, now=T0 + 11) == []                       # invite closed: nothing left to process


def test_junk_flood_cannot_block_real_redemption(mgr, bob, mailbox):
    link = mgr.create("c", now=T0)
    bid = box_id("req", link.invite_id)
    for _ in range(10):
        mailbox.put(bid, os.urandom(300))
    mailbox.put(bid, build_redemption(link, bob, now=T0 + 5))
    res = mgr.poll(mailbox, now=T0 + 10)
    assert sum(1 for _, r in res if not isinstance(r, InviteError)) == 1


def test_dropped_message_fails_closed_then_fresh_invite_works(mgr, bob, mailbox):
    link = mgr.create("c", now=T0)
    build_redemption(link, bob, now=T0 + 5)                      # mailbox drops it
    assert mgr.poll(mailbox, now=T0 + 10) == []
    link2 = mgr.create("c", now=T0 + 20)
    mailbox.put(box_id("req", link2.invite_id), build_redemption(link2, bob, now=T0 + 25))
    assert len(mgr.poll(mailbox, now=T0 + 30)) == 1


def test_mailbox_ttl_and_caps():
    t = [0]
    mb = Mailbox(ttl=100, max_per_box=2, max_blob=10, clock=lambda: t[0])
    assert mb.put("b", b"x") and mb.put("b", b"y") and not mb.put("b", b"z")   # cap
    assert not mb.put("c", b"x" * 11)                                           # size
    t[0] = 101
    assert mb.get_all("b") == []                                                # ttl
