"""Sign and verify release manifests."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


class Vendor:
    def __init__(self):
        self._key = ed25519.Ed25519PrivateKey.generate()

    def public_bytes(self):
        return self._key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign_update(self, message):
        return self._key.sign(message)


def verify_update(public, message, signature):
    key = serialization.load_der_public_key(public)
    try:
        key.verify(signature, message)
    except InvalidSignature:
        return False
    return True
