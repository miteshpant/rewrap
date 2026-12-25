"""Seal secrets to a recipient's public key."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class Keyholder:
    def __init__(self):
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def export_public(self):
        return self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def unprotect(self, blob):
        return self._key.decrypt(blob, _padding())


def _padding():
    return padding.PKCS1v15()


def protect(public, secret):
    key = serialization.load_der_public_key(public)
    return key.encrypt(secret, _padding())
