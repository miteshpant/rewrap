"""Seal secrets to a recipient's public key."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import serialization


class Recipient:
    def __init__(self):
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def public_bytes(self):
        return self._key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def unwrap(self, blob):
        return self._key.decrypt(blob, _oaep())


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def wrap(public, secret):
    key = serialization.load_der_public_key(public)
    return key.encrypt(secret, _oaep())
