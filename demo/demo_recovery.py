"""Run: python demo/demo_recovery.py   (lost device, then root-key compromise)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from p2pinvite import (Account, Device, LogError, recover_after_root_compromise, recover_lost_device,
                       resolve, verify_identity_log, verify_statement)
from p2pinvite import idlog

T0, DAY = 1_800_000_000, 86400


def accepted(state, dev, now):
    try:
        verify_statement(state, dev.device_id, b"hello", dev.sign_statement(b"hello"), now)
        return "ACCEPTED"
    except LogError as e:
        return f"rejected ({e.reason})"


acct = Account.create(T0)
phone, laptop = Device.generate("phone"), Device.generate("laptop")
acct.enroll(phone, T0 + 1); acct.enroll(laptop, T0 + 2)
root_shares, next_shares = acct.backup(k=3, n=5)
print(f"[setup] account with phone + laptop; root key and next-root key each split 3-of-5 (give to different custodians)")
print(f"[setup] phone statement: {accepted(acct.state, phone, T0 + 10)}")

print("\n--- Scenario 1: the phone is lost ---")
new_phone = Device.generate("new-phone")
log = recover_lost_device(root_shares[:3], acct.log, new_phone, [phone.device_id], T0 + DAY)
st = verify_identity_log(log)
print(f"[recover] 3 shares rebuild the root key -> enroll new phone, revoke old phone")
print(f"  lost phone   : {accepted(st, phone, T0 + DAY + 5)}")
print(f"  new phone    : {accepted(st, new_phone, T0 + DAY + 5)}")
print(f"  laptop       : {accepted(st, laptop, T0 + DAY + 5)}")

print("\n--- Scenario 2: the root key is stolen ---")
rogue = Device.generate("rogue")
acct.enroll(rogue, T0 + 50)                         # thief enrolls a device with the stolen root
thief_log = list(acct.log)
for i in range(3):                                  # ...and keeps extending the old chain
    thief_log.append(idlog.make_enroll(acct.root_sk, verify_identity_log(thief_log),
                                       Device.generate().sign_pub, f"t{i}", T0 + 9 * DAY, T0 + 60 + i))
owner_log, _ = recover_after_root_compromise(next_shares[:3], acct.log, [phone.device_id, laptop.device_id], T0 + 2 * DAY)
best = resolve([thief_log, owner_log])
st = verify_identity_log(best)
print(f"[recover] owner rotates to the pre-committed next root, keeping only phone + laptop")
print(f"  chains: thief={len(thief_log)} entries, owner={len(owner_log)} entries -> resolver picks the rotated chain: {best is owner_log}")
print(f"  rogue device : {accepted(st, rogue, T0 + 2 * DAY + 5)}")
print(f"  phone        : {accepted(st, phone, T0 + 2 * DAY + 5)}")
