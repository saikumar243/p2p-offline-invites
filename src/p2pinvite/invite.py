"""Offline invitation protocol (Stage 1).

Alice (inviter) creates a signed, expiring, single-use capability and hands the *link*
(token + redeem secret + her public bundle) to Bob out of band (QR, in person). Bob later
drops a sealed redemption into an untrusted mailbox; Alice processes it whenever she is online
and drops a sealed, signed receipt back. See docs/invite-protocol.md.
"""
import base64
import json
import os
import threading
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .identity import Identity, PublicIdentity, verify
from .ledger import Ledger
from .mailbox import Mailbox, box_id
from .seal import SealError, seal, unseal

D_INVITE = b"p2pinvite/v1/invite\x00"
D_REDEEM_KEY = b"p2pinvite/v1/redeem-possession\x00"
D_REDEEM_ID = b"p2pinvite/v1/redeem-identity\x00"
D_RECEIPT = b"p2pinvite/v1/receipt\x00"
MAX_LIFETIME = 7 * 24 * 3600
DEFAULT_LIFETIME = 72 * 3600
DEFAULT_SKEW = 300


class InviteError(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


@dataclass
class InviteLink:
    """Shared out of band. Contains a secret (`redeem_secret`): treat like a password."""
    inviter: PublicIdentity
    body: dict
    sig: bytes
    redeem_secret: bytes

    def encode(self) -> str:
        return "p2pinvite1:" + _b64(canon({
            "inviter": self.inviter.to_bytes().hex(), "body": self.body,
            "sig": self.sig.hex(), "rs": self.redeem_secret.hex()}))

    @classmethod
    def decode(cls, s: str) -> "InviteLink":
        try:
            if not s.startswith("p2pinvite1:"):
                raise ValueError
            d = json.loads(_unb64(s[len("p2pinvite1:"):]))
            return cls(PublicIdentity.from_bytes(bytes.fromhex(d["inviter"])), d["body"],
                       bytes.fromhex(d["sig"]), bytes.fromhex(d["rs"]))
        except Exception:
            raise InviteError("bad_format", "cannot parse invite link")

    @property
    def invite_id(self) -> str:
        return self.body["id"]


def _check_body(body: dict):
    try:
        ok = (body["v"] == 1 and isinstance(body["id"], str) and len(bytes.fromhex(body["id"])) == 16
              and isinstance(body["scope"], str) and isinstance(body["iat"], int)
              and isinstance(body["exp"], int) and len(bytes.fromhex(body["redeem_pub"])) == 32
              and (body.get("bind") is None or isinstance(body["bind"], str)))
    except Exception:
        ok = False
    if not ok:
        raise InviteError("bad_format", "malformed invite body")


def verify_link(link: InviteLink, now: int = None, skew: int = DEFAULT_SKEW) -> dict:
    """Invitee-side checks. Raises InviteError; returns the body if the link is acceptable."""
    now = int(time.time()) if now is None else now
    b = link.body
    _check_body(b)
    if b["inviter"] != link.inviter.peer_id:
        raise InviteError("bad_signature", "inviter id does not match bundle")
    if not link.inviter.verify(link.sig, D_INVITE + canon(b)):
        raise InviteError("bad_signature", "invite signature invalid")
    if b["exp"] - b["iat"] > MAX_LIFETIME:
        raise InviteError("bad_format", "lifetime exceeds policy")
    if now > b["exp"] + skew:
        raise InviteError("expired", "invite expired")
    if now < b["iat"] - skew:
        raise InviteError("bad_format", "invite from the future")
    rs = Ed25519PrivateKey.from_private_bytes(link.redeem_secret)
    if rs.public_key().public_bytes_raw().hex() != b["redeem_pub"]:
        raise InviteError("bad_signature", "redeem secret does not match token")
    return b


def build_redemption(link: InviteLink, invitee: Identity, now: int = None) -> bytes:
    """Invitee: produce the sealed redemption blob to drop into box_id('req', invite_id)."""
    now = int(time.time()) if now is None else now
    b = verify_link(link, now)
    body = {"v": 1, "type": "redeem", "invite_id": b["id"], "invitee": invitee.public.to_bytes().hex(),
            "ts": now, "nonce": os.urandom(16).hex()}
    rs = Ed25519PrivateKey.from_private_bytes(link.redeem_secret)
    msg = canon({"body": body,
                 "sig_redeem": rs.sign(D_REDEEM_KEY + canon(body)).hex(),
                 "sig_invitee": invitee.sign(D_REDEEM_ID + canon(body)).hex()})
    return seal(link.inviter.dh_pub, msg, aad=bytes.fromhex(b["id"]))


@dataclass
class Receipt:
    invite_id: str
    inviter: str
    invitee: str
    scope: str
    ts: int


def open_receipt(link: InviteLink, invitee: Identity, blob: bytes) -> Receipt:
    """Invitee: open and verify the inviter's signed acceptance."""
    try:
        d = json.loads(unseal(invitee.dh_sk, blob, aad=bytes.fromhex(link.invite_id)))
        body, sig = d["body"], bytes.fromhex(d["sig"])
    except (SealError, KeyError, ValueError):
        raise InviteError("bad_format", "cannot open receipt")
    if not link.inviter.verify(sig, D_RECEIPT + canon(body)):
        raise InviteError("bad_signature", "receipt signature invalid")
    if (body.get("type") != "accept" or body.get("invite_id") != link.invite_id
            or body.get("invitee") != invitee.peer_id or body.get("inviter") != link.inviter.peer_id):
        raise InviteError("bad_format", "receipt does not match this invite")
    return Receipt(body["invite_id"], body["inviter"], body["invitee"], body["scope"], body["ts"])


@dataclass
class Accepted:
    invite_id: str
    invitee: PublicIdentity
    scope: str
    receipt_blob: bytes


class InviteManager:
    def __init__(self, identity: Identity, ledger: Ledger = None, skew: int = DEFAULT_SKEW,
                 max_lifetime: int = MAX_LIFETIME):
        self.id, self.ledger = identity, ledger or Ledger()
        self.skew, self.max_lifetime = skew, max_lifetime
        self._lock = threading.Lock()

    def create(self, scope: str, lifetime: int = DEFAULT_LIFETIME, bind: str = None,
               now: int = None) -> InviteLink:
        now = int(time.time()) if now is None else now
        if not 0 < lifetime <= self.max_lifetime:
            raise InviteError("bad_format", "lifetime out of policy")
        rs = Ed25519PrivateKey.generate()
        body = {"v": 1, "id": os.urandom(16).hex(), "inviter": self.id.peer_id, "scope": scope,
                "iat": now, "exp": now + lifetime, "bind": bind,
                "redeem_pub": rs.public_key().public_bytes_raw().hex()}
        sig = self.id.sign(D_INVITE + canon(body))
        self.ledger.add(body["id"], {"scope": scope, "iat": now, "exp": body["exp"], "bind": bind,
                                     "redeem_pub": body["redeem_pub"]})
        return InviteLink(self.id.public, body, sig, rs.private_bytes_raw())

    def revoke(self, invite_id: str):
        with self._lock:
            if self.ledger.get(invite_id) and self.ledger.get(invite_id)["state"] == "open":
                self.ledger.mark(invite_id, "revoked")

    def process(self, invite_id: str, blob: bytes, now: int = None) -> Accepted:
        """Verify one redemption blob. Raises InviteError (reason codes in docs)."""
        now = int(time.time()) if now is None else now
        with self._lock:
            rec = self.ledger.get(invite_id)
            if rec is None:
                raise InviteError("unknown", "no such invite")
            try:
                d = json.loads(unseal(self.id.dh_sk, blob, aad=bytes.fromhex(invite_id)))
                body, sig_r, sig_i = d["body"], bytes.fromhex(d["sig_redeem"]), bytes.fromhex(d["sig_invitee"])
                invitee = PublicIdentity.from_bytes(bytes.fromhex(body["invitee"]))
                ts, ok_shape = body["ts"], (body["v"] == 1 and body["type"] == "redeem"
                                            and body["invite_id"] == invite_id and isinstance(body["ts"], int))
            except (SealError, KeyError, ValueError, TypeError, json.JSONDecodeError):
                raise InviteError("bad_format", "cannot open redemption")
            if not ok_shape:
                raise InviteError("bad_format", "redemption fields invalid")
            if rec["state"] == "used":
                raise InviteError("replayed", "invite already redeemed")
            if rec["state"] == "revoked":
                raise InviteError("revoked", "invite revoked")
            if now > rec["exp"] + self.skew:
                raise InviteError("expired", "invite expired before processing")
            if not (rec["iat"] - self.skew <= ts <= min(now, rec["exp"]) + self.skew):
                raise InviteError("expired", "redemption timestamp outside validity window")
            if not verify(bytes.fromhex(rec["redeem_pub"]), sig_r, D_REDEEM_KEY + canon(body)):
                raise InviteError("bad_signature", "no proof of redeem secret")
            if not invitee.verify(sig_i, D_REDEEM_ID + canon(body)):
                raise InviteError("bad_signature", "no proof of invitee identity")
            if rec.get("bind") and rec["bind"] != invitee.peer_id:
                raise InviteError("wrong_invitee", "invite is bound to another identity")
            # consume first (persisted), then build the receipt: at-most-once
            self.ledger.mark(invite_id, "used", invitee=invitee.peer_id, used_at=now)
            rbody = {"v": 1, "type": "accept", "invite_id": invite_id, "inviter": self.id.peer_id,
                     "invitee": invitee.peer_id, "scope": rec["scope"], "ts": now}
            receipt = seal(invitee.dh_pub, canon({"body": rbody, "sig": self.id.sign(D_RECEIPT + canon(rbody)).hex()}),
                           aad=bytes.fromhex(invite_id))
            return Accepted(invite_id, invitee, rec["scope"], receipt)

    def poll(self, mailbox: Mailbox, now: int = None):
        """Come online: process every open invite's box; post receipts.
        Returns a list of (invite_id, Accepted | InviteError)."""
        now = int(time.time()) if now is None else now
        results = []
        for iid in list(self.ledger.open_ids()):
            for blob in mailbox.get_all(box_id("req", iid)):
                try:
                    acc = self.process(iid, blob, now)
                except InviteError as e:
                    results.append((iid, e))
                    continue
                mailbox.put(box_id("rcpt", iid), acc.receipt_blob)
                results.append((iid, acc))
                break          # invite consumed; remaining blobs would be replays
        return results
