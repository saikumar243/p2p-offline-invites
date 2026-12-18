"""Device keys. A device signs day-to-day statements; only the root key can enroll or revoke devices."""
import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

D_STMT = b"p2pinvite/v1/device-statement\x00"


def device_id_of(sign_pub: bytes) -> str:
    return hashlib.sha256(b"p2pinvite/device/v1" + sign_pub).hexdigest()[:32]


class Device:
    def __init__(self, sk: Ed25519PrivateKey, label: str = "device"):
        self._sk, self.label = sk, label
        self.sign_pub = sk.public_key().public_bytes_raw()
        self.device_id = device_id_of(self.sign_pub)

    @classmethod
    def generate(cls, label: str = "device") -> "Device":
        return cls(Ed25519PrivateKey.generate(), label)

    def sign_statement(self, msg: bytes) -> bytes:
        return self._sk.sign(D_STMT + msg)
