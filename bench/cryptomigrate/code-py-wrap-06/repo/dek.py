"""Seal secrets to a recipient's public key."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class Custodian:
    def __init__(self):
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def public_bytes(self):
        return self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def unwrap_dek(self, blob):
        return self._key.decrypt(blob, _padding())


def _padding():
    return padding.PKCS1v15()


def wrap_dek(public, secret):
    key = serialization.load_der_public_key(public)
    return key.encrypt(secret, _padding())
