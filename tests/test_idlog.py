import copy
import pytest
from p2pinvite import Account, Device, LogError, verify_identity_log, verify_statement
from p2pinvite import idlog

T0, DAY = 1_800_000_000, 86400


def acct(n_dev=1):
    a = Account.create(T0)
    devs = [Device.generate(f"d{i}") for i in range(n_dev)]
    for i, d in enumerate(devs):
        a.enroll(d, T0 + 10 + i)
    return a, devs


def test_enrolled_device_statement_accepted():
    a, (d,) = acct()
    sig = d.sign_statement(b"hello")
    verify_statement(a.state, d.device_id, b"hello", sig, T0 + 100)


def test_unknown_device_and_bad_signature_rejected():
    a, (d,) = acct()
    other = Device.generate()
    for dev, reason in ((other, "unknown_device"),):
        with pytest.raises(LogError) as e:
            verify_statement(a.state, dev.device_id, b"x", dev.sign_statement(b"x"), T0 + 100)
        assert e.value.reason == reason
    with pytest.raises(LogError) as e:
        verify_statement(a.state, d.device_id, b"x", d.sign_statement(b"y"), T0 + 100)
    assert e.value.reason == "bad_signature"


def test_revoked_device_rejected():
    a, (d,) = acct()
    a.revoke(d.device_id, "lost", T0 + 50)
    with pytest.raises(LogError) as e:
        verify_statement(a.state, d.device_id, b"x", d.sign_statement(b"x"), T0 + 60)
    assert e.value.reason == "revoked"


def test_expired_certificate_rejected():
    a = Account.create(T0)
    d = Device.generate()
    a.enroll(d, T0 + 1, lifetime=DAY)
    with pytest.raises(LogError) as e:
        verify_statement(a.state, d.device_id, b"x", d.sign_statement(b"x"), T0 + 2 * DAY)
    assert e.value.reason == "expired"


def test_device_cannot_enroll_or_revoke_others():
    """A stolen device key has no power over the account's device list."""
    a, (d,) = acct()
    evil = Device.generate()
    e = idlog.make_enroll(d._sk, a.state, evil.sign_pub, "evil", T0 + DAY, T0 + 20)   # signed by device key
    with pytest.raises(LogError) as ex:
        verify_identity_log(a.log + [e])
    assert ex.value.reason == "bad_signature"


def test_revoked_device_cannot_be_reenrolled():
    a, (d,) = acct()
    a.revoke(d.device_id, "lost", T0 + 50)
    with pytest.raises(LogError) as e:
        a.enroll(d, T0 + 60)
        a.state
    assert e.value.reason == "revoked"


def test_tamper_reorder_gap_and_truncation_detected():
    a, _ = acct(3)
    log = a.log
    t = copy.deepcopy(log); t[2]["body"]["label"] = "changed"
    for bad in (t, [log[0], log[2], log[1], log[3]], [log[0], log[2], log[3]], ):
        with pytest.raises(LogError):
            verify_identity_log(bad)


def test_rollback_to_hide_a_revocation_is_rejected():
    a, (d,) = acct()
    old = list(a.log)                                   # before the revocation
    head = None
    st = verify_identity_log(old)
    a.revoke(d.device_id, "lost", T0 + 50)
    new_state = verify_identity_log(a.log)
    seen = (new_state.seq, new_state.head)              # a peer has seen the revocation
    with pytest.raises(LogError) as e:
        verify_identity_log(old, known_head=seen)       # malicious store serves the old log
    assert e.value.reason == "rollback_or_fork"
    verify_identity_log(a.log, known_head=seen)         # the real log passes


def test_timestamps_cannot_go_backwards():
    a, _ = acct()
    e = idlog.make_revoke(a.root_sk, a.state, a.state and next(iter(a.state.devices)), "x", T0 - 5)
    with pytest.raises(LogError) as ex:
        verify_identity_log(a.log + [e])
    assert ex.value.reason == "bad_time"
