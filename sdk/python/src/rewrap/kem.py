"""Key encapsulation schemes (RWP v1). Primitives come from `cryptography`."""

from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

_X = 32


def _x_pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes_raw()


def _combine(label: bytes, *parts: bytes) -> bytes:
    h = hashlib.sha3_256(label)
    for p in parts:
        h.update(p)
    return h.digest()


class Hybrid:
    """X25519 + ML-KEM-768 (FIPS 203), combined X-Wing style. Post-quantum."""

    name = "X25519MLKEM768"
    post_quantum = True
    public_key_size = _X + 1184
    private_key_size = _X + 64
    encapsulation_size = _X + 1088
    _label = b"rewrap/v1/kem/X25519MLKEM768"

    def generate_key(self) -> tuple[bytes, bytes]:
        xk = X25519PrivateKey.generate()
        seed = os.urandom(64)
        dk = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed)
        return _x_pub(xk) + dk.public_key().public_bytes_raw(), xk.private_bytes_raw() + seed

    def _split(self, priv: bytes):
        if len(priv) != self.private_key_size:
            raise ValueError("kem: wrong private key size")
        return X25519PrivateKey.from_private_bytes(priv[:_X]), mlkem.MLKEM768PrivateKey.from_seed_bytes(priv[_X:])

    def public_key(self, priv: bytes) -> bytes:
        xk, dk = self._split(priv)
        return _x_pub(xk) + dk.public_key().public_bytes_raw()

    def encapsulate(self, pub: bytes) -> tuple[bytes, bytes]:
        if len(pub) != self.public_key_size:
            raise ValueError("kem: wrong public key size")
        xpub = X25519PublicKey.from_public_bytes(pub[:_X])
        ek = mlkem.MLKEM768PublicKey.from_public_bytes(pub[_X:])
        eph = X25519PrivateKey.generate()
        ss_x = eph.exchange(xpub)
        ss_m, ct_m = ek.encapsulate()
        eph_pub = _x_pub(eph)
        return _combine(self._label, ss_m, ss_x, eph_pub, pub[:_X]), eph_pub + ct_m

    def decapsulate(self, priv: bytes, enc: bytes) -> bytes:
        if len(enc) != self.encapsulation_size:
            raise ValueError("kem: wrong encapsulation size")
        xk, dk = self._split(priv)
        ss_x = xk.exchange(X25519PublicKey.from_public_bytes(enc[:_X]))
        ss_m = dk.decapsulate(enc[_X:])
        return _combine(self._label, ss_m, ss_x, enc[:_X], _x_pub(xk))


class X25519:
    """Classical X25519. Quantum-vulnerable; exists to read and upgrade legacy data."""

    name = "X25519"
    post_quantum = False
    public_key_size = _X
    private_key_size = _X
    encapsulation_size = _X
    _label = b"rewrap/v1/kem/X25519"

    def generate_key(self) -> tuple[bytes, bytes]:
        k = X25519PrivateKey.generate()
        return _x_pub(k), k.private_bytes_raw()

    def public_key(self, priv: bytes) -> bytes:
        return _x_pub(X25519PrivateKey.from_private_bytes(priv))

    def encapsulate(self, pub: bytes) -> tuple[bytes, bytes]:
        if len(pub) != _X:
            raise ValueError("kem: wrong public key size")
        eph = X25519PrivateKey.generate()
        dh = eph.exchange(X25519PublicKey.from_public_bytes(pub))
        eph_pub = _x_pub(eph)
        return _combine(self._label, dh, eph_pub, pub), eph_pub

    def decapsulate(self, priv: bytes, enc: bytes) -> bytes:
        if len(enc) != _X:
            raise ValueError("kem: wrong encapsulation size")
        k = X25519PrivateKey.from_private_bytes(priv)
        dh = k.exchange(X25519PublicKey.from_public_bytes(enc))
        return _combine(self._label, dh, enc, _x_pub(k))


HYBRID = Hybrid()
X25519 = X25519()  # noqa: F811 - module-level singleton
_SCHEMES = {HYBRID.name: HYBRID, X25519.name: X25519}


def lookup(name: str):
    try:
        return _SCHEMES[name]
    except KeyError:
        raise ValueError(f"kem: unknown scheme {name!r}") from None
