"""Derive session keys with another party."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Peer:
    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())

    def public_key_bytes(self):
        return self._key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def finish(self, msg):
        return _derive(self._key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), msg)))


def _derive(shared):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"handshake session").derive(shared)


def start(peer):
    """Returns (key, message): send the message, keep the key."""
    curve = ec.SECP256R1()
    eph = ec.generate_private_key(curve)
    shared = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, peer))
    return _derive(shared), eph.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
