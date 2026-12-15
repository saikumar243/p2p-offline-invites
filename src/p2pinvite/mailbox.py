"""Untrusted store-and-forward mailbox (in-process model).

Box IDs are derived from the invite ID, so they are random-looking, per-invite, and not
linkable to any identity. The mailbox can drop, duplicate, reorder and inject; the
protocol must stay safe anyway (see tests/test_hostile_mailbox.py).
"""
import hashlib
import time
from collections import defaultdict, deque


def box_id(kind: str, invite_id: str) -> str:
    """kind: 'req' (redemption -> inviter) or 'rcpt' (receipt -> invitee)."""
    return hashlib.sha256(f"p2pinvite/box/{kind}/".encode() + bytes.fromhex(invite_id)).hexdigest()


class Mailbox:
    def __init__(self, ttl=14 * 24 * 3600, max_per_box=16, max_blob=4096, clock=time.time):
        self.ttl, self.max_per_box, self.max_blob, self.clock = ttl, max_per_box, max_blob, clock
        self._boxes = defaultdict(deque)

    def put(self, bid: str, blob: bytes) -> bool:
        if len(blob) > self.max_blob:
            return False
        self._purge(bid)
        if len(self._boxes[bid]) >= self.max_per_box:
            return False
        self._boxes[bid].append((self.clock(), blob))
        return True

    def get_all(self, bid: str):
        """Non-destructive read (the reader may be offline and re-poll)."""
        self._purge(bid)
        return [b for _, b in self._boxes[bid]]

    def delete(self, bid: str):
        self._boxes.pop(bid, None)

    def _purge(self, bid):
        now, q = self.clock(), self._boxes[bid]
        while q and now - q[0][0] > self.ttl:
            q.popleft()
