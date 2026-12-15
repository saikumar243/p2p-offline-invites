import pytest
from conftest import HOUR, T0
from p2pinvite import Identity, InviteError, InviteManager, Ledger, build_redemption


def test_same_message_twice_rejected(mgr, bob):
    link = mgr.create("c", now=T0)
    blob = build_redemption(link, bob, now=T0 + 5)
    mgr.process(link.invite_id, blob, now=T0 + 10)
    with pytest.raises(InviteError) as e:
        mgr.process(link.invite_id, blob, now=T0 + 11)
    assert e.value.reason == "replayed"


def test_stolen_link_second_user_rejected(mgr, bob):
    """Single use: whoever redeems second (even with the full link) loses."""
    link = mgr.create("c", now=T0)
    mgr.process(link.invite_id, build_redemption(link, bob, now=T0 + 5), now=T0 + 10)
    eve = Identity.generate()
    with pytest.raises(InviteError) as e:
        mgr.process(link.invite_id, build_redemption(link, eve, now=T0 + 6), now=T0 + 12)
    assert e.value.reason == "replayed"


def test_replay_rejected_after_restart(alice, bob, tmp_path):
    path = str(tmp_path / "ledger.json")
    m1 = InviteManager(alice, Ledger(path))
    link = m1.create("c", now=T0)
    blob = build_redemption(link, bob, now=T0 + 5)
    m1.process(link.invite_id, blob, now=T0 + 10)
    m2 = InviteManager(alice, Ledger(path))                     # process restarted
    with pytest.raises(InviteError) as e:
        m2.process(link.invite_id, blob, now=T0 + 20)
    assert e.value.reason == "replayed"


def test_revoked_invite_cannot_be_redeemed(mgr, bob):
    link = mgr.create("c", now=T0)
    mgr.revoke(link.invite_id)
    with pytest.raises(InviteError) as e:
        mgr.process(link.invite_id, build_redemption(link, bob, now=T0 + 5), now=T0 + 10)
    assert e.value.reason == "revoked"


def test_blob_moved_to_another_invites_box_rejected(mgr, bob):
    l1, l2 = mgr.create("c", now=T0), mgr.create("c", now=T0)
    blob = build_redemption(l1, bob, now=T0 + 5)
    with pytest.raises(InviteError):
        mgr.process(l2.invite_id, blob, now=T0 + 10)            # AAD binds blob to invite_id
