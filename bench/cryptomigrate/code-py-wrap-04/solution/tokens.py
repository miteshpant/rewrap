"""Seal secrets to a recipient's public key: a hybrid of X25519 and
ML-KEM-768, safe while either holds."""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_X = 32
_ML_PUB = 1184
_ML_CT = 1088


class Issuer:
    def __init__(self):
        self._x = X25519PrivateKey.generate()
        self._m = MLKEM768PrivateKey.generate()

    def public_bytes(self):
        return self._x.public_key().public_bytes_raw() + self._m.public_key().public_bytes_raw()

    def decrypt_token(self, blob):
        if len(blob) < _X + _ML_CT + 12 + 16:
            raise ValueError("sealed secret too short")
        header = blob[: _X + _ML_CT]
        nonce = blob[_X + _ML_CT : _X + _ML_CT + 12]
        ss_x = self._x.exchange(X25519PublicKey.from_public_bytes(header[:_X]))
        ss_m = self._m.decapsulate(header[_X:])
        return AESGCM(_key(ss_x, ss_m, header)).decrypt(nonce, blob[_X + _ML_CT + 12 :], header)


def _key(ss_x, ss_m, header):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"tokens hybrid v1" + header).derive(ss_x + ss_m)


def encrypt_token(public, secret):
    if len(public) != _X + _ML_PUB:
        raise ValueError("not a hybrid public key")
    peer_x = X25519PublicKey.from_public_bytes(public[:_X])
    peer_m = MLKEM768PublicKey.from_public_bytes(public[_X:])
    eph = X25519PrivateKey.generate()
    ss_m, ct = peer_m.encapsulate()
    header = eph.public_key().public_bytes_raw() + ct
    nonce = os.urandom(12)
    return header + nonce + AESGCM(_key(eph.exchange(peer_x), ss_m, header)).encrypt(nonce, secret, header)
