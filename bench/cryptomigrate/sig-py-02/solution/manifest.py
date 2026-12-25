"""Sign and verify release manifests: a hybrid of Ed25519 and ML-DSA-65.
A signature is valid only if both halves verify, so it holds while either
algorithm does."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

_ED_PUB, _ED_SIG = 32, 64
_ML_PUB, _ML_SIG = 1952, 3309


class Publisher:
    def __init__(self):
        self._ed = Ed25519PrivateKey.generate()
        self._ml = MLDSA65PrivateKey.generate()

    def public_key_bytes(self):
        return self._ed.public_key().public_bytes_raw() + self._ml.public_key().public_bytes_raw()

    def sign_manifest(self, message):
        return self._ed.sign(message) + self._ml.sign(message)


def verify_manifest(public, message, signature):
    if len(public) != _ED_PUB + _ML_PUB or len(signature) != _ED_SIG + _ML_SIG:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(public[:_ED_PUB]).verify(signature[:_ED_SIG], message)
        MLDSA65PublicKey.from_public_bytes(public[_ED_PUB:]).verify(signature[_ED_SIG:], message)
    except (InvalidSignature, ValueError):
        return False
    return True
