"""Inviter-side state: issued invites and their lifecycle (open -> used | revoked).

Replay protection lives here, so it MUST survive restarts: every mutation is persisted
(atomic write) before a receipt is produced. At-most-once beats exactly-once.
"""
import json
import os
import tempfile


class Ledger:
    def __init__(self, path=None):
        self.path, self.records = path, {}
        if path and os.path.exists(path):
            with open(path) as f:
                self.records = json.load(f)

    def _save(self):
        if not self.path:
            return
        d = os.path.dirname(os.path.abspath(self.path))
        fd, tmp = tempfile.mkstemp(dir=d)
        with os.fdopen(fd, "w") as f:
            json.dump(self.records, f)
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp, self.path)

    def add(self, invite_id: str, rec: dict):
        self.records[invite_id] = dict(rec, state="open")
        self._save()

    def get(self, invite_id: str):
        return self.records.get(invite_id)

    def mark(self, invite_id: str, state: str, **extra):
        self.records[invite_id].update(state=state, **extra)
        self._save()

    def open_ids(self):
        return [i for i, r in self.records.items() if r["state"] == "open"]

    def prune(self, now: int, skew: int):
        """Drop records that can never be accepted again (expired). Bounded storage."""
        dead = [i for i, r in self.records.items() if r["exp"] + skew < now]
        for i in dead:
            del self.records[i]
        if dead:
            self._save()
        return len(dead)
