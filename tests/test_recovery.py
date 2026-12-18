import pytest
from p2pinvite import (Account, Device, LogError, recover_after_root_compromise, recover_lost_device,
                       recover_root, resolve, verify_identity_log, verify_statement)
from p2pinvite import idlog

T0, DAY = 1_800_000_000, 86400


def setup():
    a = Account.create(T0)
    phone, laptop = Device.generate("phone"), Device.generate("laptop")
    a.enroll(phone, T0 + 1); a.enroll(laptop, T0 + 2)
    root_sh, next_sh = a.backup(3, 5)
    return a, phone, laptop, root_sh, next_sh


def test_lost_phone_recovery():
    a, phone, laptop, root_sh, _ = setup()
    new_phone = Device.generate("new-phone")
    log = recover_lost_device(root_sh[:3], a.log, new_phone, [phone.device_id], T0 + 100)
    st = verify_identity_log(log)
    verify_statement(st, new_phone.device_id, b"hi", new_phone.sign_statement(b"hi"), T0 + 200)
    verify_statement(st, laptop.device_id, b"hi", laptop.sign_statement(b"hi"), T0 + 200)   # untouched
    with pytest.raises(LogError):
        verify_statement(st, phone.device_id, b"hi", phone.sign_statement(b"hi"), T0 + 200)


def test_recovery_with_wrong_or_too_few_shares_fails():
    a, phone, _, root_sh, next_sh = setup()
    nd = Device.generate()
    with pytest.raises(Exception):
        recover_lost_device(root_sh[:2], a.log, nd, [phone.device_id], T0 + 100)
    with pytest.raises(LogError) as e:                       # next-root shares are not the root key
        recover_lost_device(next_sh[:3], a.log, nd, [phone.device_id], T0 + 100)
    assert e.value.reason == "wrong_shares"


def test_root_compromise_rotation_revokes_thief_devices():
    a, phone, laptop, root_sh, next_sh = setup()
    # thief steals the root key and enrolls a rogue device (events are validly signed)
    rogue = Device.generate("rogue")
    a.enroll(rogue, T0 + 50)
    # owner rotates, keeping only the devices they recognise
    new_log, new_next_seed = recover_after_root_compromise(
        next_sh[1:4], a.log, [phone.device_id, laptop.device_id], T0 + 100)
    st = verify_identity_log(new_log)
    assert st.rotations == 1
    verify_statement(st, phone.device_id, b"x", phone.sign_statement(b"x"), T0 + 200)
    with pytest.raises(LogError) as e:
        verify_statement(st, rogue.device_id, b"x", rogue.sign_statement(b"x"), T0 + 200)
    assert e.value.reason == "revoked"
    assert len(new_next_seed) == 32


def test_old_root_is_powerless_after_rotation():
    a, phone, laptop, root_sh, next_sh = setup()
    new_log, _ = recover_after_root_compromise(next_sh[:3], a.log, [phone.device_id], T0 + 100)
    st = verify_identity_log(new_log)
    thief_dev = Device.generate()
    e = idlog.make_enroll(a.root_sk, st, thief_dev.sign_pub, "t", T0 + DAY, T0 + 150)   # old root key
    with pytest.raises(LogError) as ex:
        verify_identity_log(new_log + [e])
    assert ex.value.reason == "bad_signature"


def test_thief_cannot_rotate_without_the_precommitted_key():
    a, *_ = setup()
    fake_next = idlog.Ed25519PrivateKey.generate()
    e = idlog.make_rotate(fake_next, a.state, fake_next.public_key().public_bytes_raw(), [], T0 + 100)
    with pytest.raises(LogError) as ex:
        verify_identity_log(a.log + [e])
    assert ex.value.reason == "bad_rotation"
    # even the thief holding the CURRENT root key cannot sign a rotate
    e2 = idlog.make_rotate(a.root_sk, a.state, fake_next.public_key().public_bytes_raw(), [], T0 + 100)
    with pytest.raises(LogError):
        verify_identity_log(a.log + [e2])


def test_wrong_next_shares_cannot_rotate():
    a, phone, _, root_sh, next_sh = setup()
    with pytest.raises(LogError) as e:
        recover_after_root_compromise(root_sh[:3], a.log, [phone.device_id], T0 + 100)
    assert e.value.reason == "wrong_shares"


def test_fork_resolution_rotation_beats_thief_even_if_thief_chain_is_longer():
    a, phone, laptop, root_sh, next_sh = setup()
    base = list(a.log)
    # thief extends the old chain with several validly signed events
    thief_chain = list(base)
    for i in range(3):
        st = verify_identity_log(thief_chain)
        thief_chain.append(idlog.make_enroll(a.root_sk, st, Device.generate().sign_pub, f"t{i}", T0 + DAY, T0 + 60 + i))
    owner_chain, _ = recover_after_root_compromise(next_sh[:3], base, [phone.device_id], T0 + 100)
    assert len(thief_chain) > len(owner_chain)
    assert resolve([thief_chain, owner_chain]) == owner_chain
    assert resolve([owner_chain, thief_chain]) == owner_chain


def test_non_rotation_fork_is_reported_not_silently_resolved():
    a, phone, laptop, *_ = setup()
    base = list(a.log)
    x = base + [idlog.make_revoke(a.root_sk, verify_identity_log(base), phone.device_id, "a", T0 + 60)]
    y = base + [idlog.make_revoke(a.root_sk, verify_identity_log(base), laptop.device_id, "b", T0 + 61)]
    with pytest.raises(LogError) as e:
        resolve([x, y])
    assert e.value.reason == "fork"


def test_resolve_ignores_invalid_chains():
    a, phone, *_ = setup()
    bad = list(a.log); bad[1] = {"body": dict(bad[1]["body"], label="x"), "sig": bad[1]["sig"]}
    assert resolve([bad, a.log]) == a.log


def test_recover_root_checks_against_log():
    a, *_ , root_sh, next_sh = setup()
    assert recover_root(root_sh[:3], a.log).private_bytes_raw() == a.root_seed
