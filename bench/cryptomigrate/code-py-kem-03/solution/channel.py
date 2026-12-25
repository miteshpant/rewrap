"""Derive session keys with another party: a hybrid of X25519 and
ML-KEM-768, safe while either holds."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_X = 32
_ML_PUB = 1184
_ML_CT = 1088


class Endpoint:
    def __init__(self):
        self._x = X25519PrivateKey.generate()
        self._m = MLKEM768PrivateKey.generate()

    def public_bytes(self):
        return self._x.public_key().public_bytes_raw() + self._m.public_key().public_bytes_raw()

    def accept_channel(self, msg):
        if len(msg) != _X + _ML_CT:
            raise ValueError("bad session message")
        ss_x = self._x.exchange(X25519PublicKey.from_public_bytes(msg[:_X]))
        return _derive(ss_x, self._m.decapsulate(msg[_X:]), msg)


def _derive(ss_x, ss_m, msg):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"channel hybrid session v1" + msg).derive(ss_x + ss_m)


def open_channel(peer):
    """Returns (key, message): send the message, keep the key."""
    if len(peer) != _X + _ML_PUB:
        raise ValueError("not a hybrid public key")
    eph = X25519PrivateKey.generate()
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(peer[:_X]))
    ss_m, ct = MLKEM768PublicKey.from_public_bytes(peer[_X:]).encapsulate()
    msg = eph.public_key().public_bytes_raw() + ct
    return _derive(ss_x, ss_m, msg), msg
