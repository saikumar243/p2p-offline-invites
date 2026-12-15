"""Self-certifying identities: peer_id = SHA-256(sign_pub || dh_pub)."""
import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


def _peer_id(sign_pub: bytes, dh_pub: bytes) -> str:
    return hashlib.sha256(b"p2pinvite/id/v1" + sign_pub + dh_pub).hexdigest()


class PublicIdentity:
    def __init__(self, sign_pub: bytes, dh_pub: bytes):
        if len(sign_pub) != 32 or len(dh_pub) != 32:
            raise ValueError("bad key length")
        self.sign_pub, self.dh_pub = sign_pub, dh_pub

    @property
    def peer_id(self) -> str:
        return _peer_id(self.sign_pub, self.dh_pub)

    def to_bytes(self) -> bytes:
        return self.sign_pub + self.dh_pub

    @classmethod
    def from_bytes(cls, b: bytes) -> "PublicIdentity":
        if len(b) != 64:
            raise ValueError("bad identity bundle")
        return cls(b[:32], b[32:])

    def verify(self, sig: bytes, msg: bytes) -> bool:
        return verify(self.sign_pub, sig, msg)


def verify(sign_pub: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(sign_pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


class Identity:
    def __init__(self, sign_sk: Ed25519PrivateKey, dh_sk: X25519PrivateKey):
        self._sign, self.dh_sk = sign_sk, dh_sk
        self.public = PublicIdentity(sign_sk.public_key().public_bytes_raw(),
                                     dh_sk.public_key().public_bytes_raw())

    @classmethod
    def generate(cls) -> "Identity":
        return cls(Ed25519PrivateKey.generate(), X25519PrivateKey.generate())

    @property
    def peer_id(self) -> str:
        return self.public.peer_id

    def sign(self, msg: bytes) -> bytes:
        return self._sign.sign(msg)
