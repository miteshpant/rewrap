"""Sign and verify release manifests."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class Publisher:
    def __init__(self):
        self._key = ec.generate_private_key(ec.SECP256R1())

    def public_key_bytes(self):
        return self._key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign_manifest(self, message):
        return self._key.sign(message, ec.ECDSA(hashes.SHA256()))


def verify_manifest(public, message, signature):
    key = serialization.load_der_public_key(public)
    try:
        key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True
