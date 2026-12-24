"""Seal secrets to a recipient's public key."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class Restorer:
    def __init__(self):
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    def public_bytes(self):
        return self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def open_key(self, blob):
        return self._key.decrypt(blob, _padding())


def _padding():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA512()), algorithm=hashes.SHA512(), label=None)


def seal_key(public, secret):
    key = serialization.load_der_public_key(public)
    return key.encrypt(secret, _padding())
