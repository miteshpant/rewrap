"""Derive session keys with another party."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Party:
    def __init__(self):
        self._key = x25519.X25519PrivateKey.generate()

    def public_bytes(self):
        return self._key.public_key().public_bytes_raw()

    def accept(self, msg):
        return _derive(self._key.exchange(x25519.X25519PublicKey.from_public_bytes(msg)))


def _derive(shared):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"session session").derive(shared)


def initiate(peer):
    """Returns (key, message): send the message, keep the key."""
    eph = x25519.X25519PrivateKey.generate()
    shared = eph.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
    return _derive(shared), eph.public_key().public_bytes_raw()
