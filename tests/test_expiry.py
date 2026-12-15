import pytest
from conftest import HOUR, T0
from p2pinvite import InviteError, build_redemption, box_id, verify_link


def test_invitee_refuses_expired_link(mgr, bob):
    link = mgr.create("c", lifetime=HOUR, now=T0)
    with pytest.raises(InviteError) as e:
        build_redemption(link, bob, now=T0 + 2 * HOUR)
    assert e.value.reason == "expired"


def test_inviter_rejects_if_processed_after_expiry(mgr, bob, mailbox):
    link = mgr.create("c", lifetime=HOUR, now=T0)
    blob = build_redemption(link, bob, now=T0 + 600)           # redeemed in time...
    with pytest.raises(InviteError) as e:
        mgr.process(link.invite_id, blob, now=T0 + 3 * HOUR)    # ...but Alice is back too late
    assert e.value.reason == "expired"


def test_backdated_timestamp_does_not_extend_validity(mgr, bob):
    link = mgr.create("c", lifetime=HOUR, now=T0)
    blob = build_redemption(link, bob, now=T0 + 600)
    with pytest.raises(InviteError):
        mgr.process(link.invite_id, blob, now=T0 + 10 * HOUR)   # inviter's own clock decides


def test_clock_skew_grace(mgr, bob):
    link = mgr.create("c", lifetime=HOUR, now=T0)
    blob = build_redemption(link, bob, now=T0 + HOUR)
    mgr.process(link.invite_id, blob, now=T0 + HOUR + 60)       # within 5 min skew: ok


def test_lifetime_policy_enforced(mgr):
    for bad in (0, -5, 8 * 24 * HOUR):
        with pytest.raises(InviteError):
            mgr.create("c", lifetime=bad, now=T0)


def test_prune_drops_dead_records(mgr):
    mgr.create("c", lifetime=HOUR, now=T0)
    assert mgr.ledger.prune(T0 + 2 * HOUR, 300) == 1 and not mgr.ledger.records


def test_future_dated_redemption_rejected(mgr, bob):
    link = mgr.create("c", now=T0)
    blob = build_redemption(link, bob, now=T0 + 1000)
    with pytest.raises(InviteError):
        mgr.process(link.invite_id, blob, now=T0 + 10)           # ts far ahead of Alice's clock
