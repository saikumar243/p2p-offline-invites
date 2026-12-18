"""Account lifecycle and recovery flows built on the identity log.

Keys: a ROOT key (rarely used; backed up with Shamir) and a pre-committed NEXT root key
(stored separately from the root). Devices hold only device keys.
"""
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import idlog, shamir
from .devices import Device

DEFAULT_CERT_LIFETIME = 30 * 24 * 3600


def _pub(sk: Ed25519PrivateKey) -> bytes:
    return sk.public_key().public_bytes_raw()


@dataclass
class Account:
    root_seed: bytes
    next_seed: bytes
    log: list

    @property
    def root_sk(self):
        return Ed25519PrivateKey.from_private_bytes(self.root_seed)

    @property
    def next_sk(self):
        return Ed25519PrivateKey.from_private_bytes(self.next_seed)

    @property
    def state(self) -> idlog.LogState:
        return idlog.verify_log(self.log)

    @classmethod
    def create(cls, now: int) -> "Account":
        root, nxt = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        return cls(root.private_bytes_raw(), nxt.private_bytes_raw(),
                   [idlog.make_genesis(root, _pub(nxt), now)])

    def enroll(self, dev: Device, now: int, lifetime: int = DEFAULT_CERT_LIFETIME) -> dict:
        e = idlog.make_enroll(self.root_sk, self.state, dev.sign_pub, dev.label, now + lifetime, now)
        self.log.append(e)
        return e

    def revoke(self, device_id: str, reason: str, now: int) -> dict:
        e = idlog.make_revoke(self.root_sk, self.state, device_id, reason, now)
        self.log.append(e)
        return e

    def backup(self, k: int = 3, n: int = 5):
        """Returns (root_shares, next_shares). Give the two sets to DIFFERENT custodians."""
        return shamir.split(self.root_seed, k, n), shamir.split(self.next_seed, k, n)


def recover_root(shares: list, log: list) -> Ed25519PrivateKey:
    """Rebuild the root key from shares and check it against the log's current root."""
    sk = Ed25519PrivateKey.from_private_bytes(shamir.combine(shares))
    if _pub(sk) != idlog.verify_log(log).root_pub:
        raise idlog.LogError("wrong_shares", "recovered key is not the account's current root")
    return sk


def recover_lost_device(root_shares: list, log: list, new_device: Device, lost_ids: list,
                        now: int, lifetime: int = DEFAULT_CERT_LIFETIME) -> list:
    """Lost or stolen device: rebuild root, enroll the replacement, revoke the lost ones.
    Returns the new log (the caller publishes it)."""
    root = recover_root(root_shares, log)
    log = list(log)
    for build in (lambda st: idlog.make_enroll(root, st, new_device.sign_pub, new_device.label, now + lifetime, now),
                  *[(lambda d: lambda st: idlog.make_revoke(root, st, d, "lost-or-stolen", now))(d) for d in lost_ids]):
        log.append(build(idlog.verify_log(log)))
    idlog.verify_log(log)
    return log


def recover_after_root_compromise(next_shares: list, log: list, keep_ids: list, now: int) -> tuple:
    """Root key leaked: rotate to the pre-committed next root. Only `keep_ids` survive; every
    other device (including any the thief enrolled) is revoked. Returns (new_log, new_next_seed)
    where new_next_seed must be backed up again."""
    st = idlog.verify_log(log)
    nxt = Ed25519PrivateKey.from_private_bytes(shamir.combine(next_shares))
    if idlog.commit(_pub(nxt)) != st.next_commit:
        raise idlog.LogError("wrong_shares", "shares do not match the pre-committed next root")
    fresh = Ed25519PrivateKey.generate()
    e = idlog.make_rotate(nxt, st, _pub(fresh), keep_ids, now)
    new_log = list(log) + [e]
    idlog.verify_log(new_log)
    return new_log, fresh.private_bytes_raw()
