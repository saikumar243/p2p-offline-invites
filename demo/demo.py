"""Run: python demo/demo.py   (simulated time: Alice and Bob are never online together)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from p2pinvite import (Identity, InviteError, InviteLink, InviteManager, Mailbox, box_id,
                       build_redemption, open_receipt)

H, T0 = 3600, 1_800_000_000
alice, bob, eve = Identity.generate(), Identity.generate(), Identity.generate()
mgr, mailbox = InviteManager(alice), Mailbox(clock=lambda: T0)

link = mgr.create("contact", lifetime=72 * H, now=T0)
text = link.encode()
print(f"[t+0h ] Alice creates a 72h invite and shows it as a QR/text ({len(text)} chars). She goes offline.")

link_bob = InviteLink.decode(text)
blob = build_redemption(link_bob, bob, now=T0 + 1 * H)
mailbox.put(box_id("req", link.invite_id), blob)
print("[t+1h ] Bob scans it and drops a sealed redemption into the untrusted mailbox. He goes offline.")

for iid, res in mgr.poll(mailbox, now=T0 + 5 * H):
    print(f"[t+5h ] Alice comes online -> accepted {res.invitee.peer_id[:12]}... scope={res.scope!r}")

(rcpt,) = mailbox.get_all(box_id("rcpt", link.invite_id))
r = open_receipt(link_bob, bob, rcpt)
print(f"[t+6h ] Bob comes online -> verified Alice's signed receipt (scope={r.scope!r})")

for label, fn in [
    ("replay of Bob's message         ", lambda: mgr.process(link.invite_id, blob, now=T0 + 7 * H)),
    ("Eve reuses the link             ", lambda: mgr.process(link.invite_id, build_redemption(link_bob, eve, now=T0 + 2 * H), now=T0 + 7 * H)),
]:
    try:
        fn()
    except InviteError as e:
        print(f"[attack] {label} -> rejected ({e.reason})")

late = mgr.create("contact", lifetime=1 * H, now=T0)
try:
    build_redemption(late, bob, now=T0 + 2 * H)
except InviteError as e:
    print(f"[attack] redeeming an expired invite -> rejected ({e.reason})")
print(f"[mailbox sees] box ids like {box_id('req', link.invite_id)[:16]}... and opaque blobs; no peer IDs")
