"""Anonymous sealed box: ephemeral X25519 -> HKDF -> ChaCha20-Poly1305.
Confidentiality + integrity for the recipient only. The sender is NOT authenticated here;
authentication comes from signatures inside the plaintext."""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class SealError(Exception):
    pass


def _key(shared: bytes, eph_pub: bytes, rcpt_pub: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=eph_pub + rcpt_pub, info=b"p2pinvite/seal/v1").derive(shared)


def seal(recipient_dh_pub: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes_raw()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_dh_pub))
    nonce = os.urandom(12)
    return eph_pub + nonce + ChaCha20Poly1305(_key(shared, eph_pub, recipient_dh_pub)).encrypt(nonce, plaintext, aad)


def unseal(dh_sk: X25519PrivateKey, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 32 + 12 + 16:
        raise SealError("short blob")
    eph_pub, nonce, ct = blob[:32], blob[32:44], blob[44:]
    try:
        shared = dh_sk.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        key = _key(shared, eph_pub, dh_sk.public_key().public_bytes_raw())
        return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)
    except (InvalidTag, ValueError):
        raise SealError("cannot open")
