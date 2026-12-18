"""Identity log: a hash-chained, root-signed history of device enrollments, revocations and
root rotations. The store that serves it is untrusted; verification is entirely client-side.

Events (body fields in addition to v, type, seq, prev, ts):
  genesis : root_pub, next_commit = H(next_root_pub)         signed by root
  enroll  : device_id, device_pub, label, not_after           signed by current root
  revoke  : device_id, reason                                 signed by current root
  rotate  : new_root_pub, next_commit, keep[]                 signed by the PRE-COMMITTED next root
After a rotation every device not listed in `keep` is revoked, so devices a thief enrolled
with a stolen root key do not survive recovery. See docs/device-recovery.md.
"""
import hashlib
import json
from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .devices import D_STMT, device_id_of
from .identity import verify

D_LOG = b"p2pinvite/v1/log\x00"
ZERO = "00" * 32


class LogError(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def canon(o) -> bytes:
    return json.dumps(o, sort_keys=True, separators=(",", ":")).encode()


def commit(pub: bytes) -> str:
    return hashlib.sha256(b"p2pinvite/next-root/v1" + pub).hexdigest()


def entry_hash(e: dict) -> str:
    return hashlib.sha256(b"p2pinvite/log-entry/v1" + canon(e)).hexdigest()


@dataclass
class LogState:
    root_pub: bytes = b""
    next_commit: str = ""
    seq: int = -1
    head: str = ZERO
    head_ts: int = 0
    rotations: int = 0
    devices: dict = field(default_factory=dict)   # device_id -> {sign_pub, label, not_after}
    revoked: dict = field(default_factory=dict)   # device_id -> seq


def _sign(sk: Ed25519PrivateKey, body: dict) -> dict:
    return {"body": body, "sig": sk.sign(D_LOG + canon(body)).hex()}


def _base(state: LogState, typ: str, ts: int) -> dict:
    return {"v": 1, "type": typ, "seq": state.seq + 1, "prev": state.head, "ts": ts}


# ---------- creating events (callers hold the right key) ----------
def make_genesis(root_sk: Ed25519PrivateKey, next_root_pub: bytes, ts: int) -> dict:
    body = {"v": 1, "type": "genesis", "seq": 0, "prev": ZERO, "ts": ts,
            "root_pub": root_sk.public_key().public_bytes_raw().hex(), "next_commit": commit(next_root_pub)}
    return _sign(root_sk, body)


def make_enroll(root_sk, state: LogState, device_pub: bytes, label: str, not_after: int, ts: int) -> dict:
    b = _base(state, "enroll", ts)
    b.update(device_id=device_id_of(device_pub), device_pub=device_pub.hex(), label=label, not_after=not_after)
    return _sign(root_sk, b)


def make_revoke(root_sk, state: LogState, device_id: str, reason: str, ts: int) -> dict:
    b = _base(state, "revoke", ts)
    b.update(device_id=device_id, reason=reason)
    return _sign(root_sk, b)


def make_rotate(next_root_sk, state: LogState, new_next_root_pub: bytes, keep: list, ts: int) -> dict:
    b = _base(state, "rotate", ts)
    b.update(new_root_pub=next_root_sk.public_key().public_bytes_raw().hex(),
             next_commit=commit(new_next_root_pub), keep=sorted(keep))
    return _sign(next_root_sk, b)


# ---------- verification ----------
def apply_entry(st: LogState, e: dict) -> LogState:
    """Verify one entry against the state and return the new state (st is not mutated)."""
    try:
        b, sig = e["body"], bytes.fromhex(e["sig"])
        typ = b["type"]
        if b["v"] != 1 or not isinstance(b["seq"], int) or not isinstance(b["ts"], int):
            raise ValueError
    except (KeyError, ValueError, TypeError):
        raise LogError("bad_format")
    if b["seq"] != st.seq + 1:
        raise LogError("bad_sequence", f"expected {st.seq + 1}, got {b['seq']}")
    if b["prev"] != st.head:
        raise LogError("bad_chain", "prev hash mismatch")
    if b["ts"] < st.head_ts:
        raise LogError("bad_time", "timestamp goes backwards")
    n = LogState(st.root_pub, st.next_commit, b["seq"], entry_hash(e), b["ts"], st.rotations,
                 dict(st.devices), dict(st.revoked))
    msg = D_LOG + canon(b)
    try:
        if typ == "genesis":
            if st.seq != -1:
                raise LogError("bad_format", "genesis not first")
            pub = bytes.fromhex(b["root_pub"])
            if not verify(pub, sig, msg):
                raise LogError("bad_signature")
            n.root_pub, n.next_commit = pub, b["next_commit"]
        elif typ == "enroll":
            if not verify(st.root_pub, sig, msg):
                raise LogError("bad_signature", "enroll must be signed by the current root")
            dpub = bytes.fromhex(b["device_pub"])
            if device_id_of(dpub) != b["device_id"]:
                raise LogError("bad_format", "device_id does not match key")
            if b["device_id"] in st.revoked:
                raise LogError("revoked", "revoked devices cannot be re-enrolled")
            if b["not_after"] <= b["ts"]:
                raise LogError("bad_format", "certificate already expired")
            n.devices[b["device_id"]] = {"sign_pub": b["device_pub"], "label": b["label"], "not_after": b["not_after"]}
        elif typ == "revoke":
            if not verify(st.root_pub, sig, msg):
                raise LogError("bad_signature", "revoke must be signed by the current root")
            if b["device_id"] not in st.devices:
                raise LogError("unknown_device")
            n.revoked[b["device_id"]] = b["seq"]
        elif typ == "rotate":
            new_pub = bytes.fromhex(b["new_root_pub"])
            if commit(new_pub) != st.next_commit:
                raise LogError("bad_rotation", "key does not match the pre-committed next root")
            if not verify(new_pub, sig, msg):
                raise LogError("bad_signature", "rotate must be signed by the pre-committed root")
            for d in st.devices:
                if d not in b["keep"] and d not in n.revoked:
                    n.revoked[d] = b["seq"]
            n.root_pub, n.next_commit, n.rotations = new_pub, b["next_commit"], st.rotations + 1
        else:
            raise LogError("bad_format", "unknown event type")
    except (KeyError, ValueError, TypeError):
        raise LogError("bad_format")
    return n


def verify_log(entries: list, known_head: Optional[tuple] = None) -> LogState:
    """Verify a full log. `known_head=(seq, hash)` is the newest head this client has already
    seen: a log that does not contain it is a rollback or a fork and is rejected."""
    st = LogState()
    hashes = []
    for e in entries:
        st = apply_entry(st, e)
        hashes.append(st.head)
    if st.seq < 0:
        raise LogError("empty")
    if known_head is not None:
        s, h = known_head
        if s >= len(hashes) or hashes[s] != h:
            raise LogError("rollback_or_fork", "served log does not contain a head we already saw")
    return st


def resolve(chains: list) -> list:
    """Pick the right chain among several served copies. Rule: the chain with a (valid) rotation
    at the first point of divergence wins; any other divergence is an equivocation -> error."""
    valid = []
    for c in chains:
        try:
            verify_log(c)
            valid.append(c)
        except LogError:
            continue
    if not valid:
        raise LogError("no_valid_chain")
    best = valid[0]
    for c in valid[1:]:
        i = 0
        while i < min(len(best), len(c)) and entry_hash(best[i]) == entry_hash(c[i]):
            i += 1
        if i == min(len(best), len(c)):
            best = c if len(c) > len(best) else best
            continue
        rb, rc = best[i]["body"]["type"] == "rotate", c[i]["body"]["type"] == "rotate"
        if rb == rc:
            raise LogError("fork", "conflicting histories without a rotation")
        best = best if rb else c
    return best


# ---------- using the state ----------
def verify_statement(st: LogState, device_id: str, msg: bytes, sig: bytes, now: int) -> None:
    """Accept a device-signed statement only if the device is enrolled, unexpired, not revoked."""
    d = st.devices.get(device_id)
    if d is None:
        raise LogError("unknown_device")
    if device_id in st.revoked:
        raise LogError("revoked")
    if now > d["not_after"]:
        raise LogError("expired", "device certificate expired")
    if not verify(bytes.fromhex(d["sign_pub"]), sig, D_STMT + msg):
        raise LogError("bad_signature")
