"""Rewrap Python SDK: post-quantum encryption by policy (RWP v1).

    from rewrap import Client, Keyring
    c = Client(Keyring.open())           # ~/.rewrap/keyring.json, shared with the Go CLI
    ct = c.encrypt(b"record", "pq-hybrid-25y")
    pt = c.decrypt(ct)
"""

from __future__ import annotations

from . import kem
from .keyring import Key, Keyring, default_path, kid_for
from .policy import BUILTIN, DEFAULT, Policy, compliant
from .rwp import (
    Header, HeaderMACError, KEMIdentity, KEMRecipient, NoIdentityError, NotRWPError, PayloadError,
    Recipient, RWPError, decrypt, decrypt_stream, encrypt, encrypt_stream, header_length, is_rwp,
    read_header, rewrap, rewrap_stream,
)

__version__ = "0.2.0"


class Client:
    """Encrypt and decrypt by policy name using a keyring."""

    def __init__(self, keyring: Keyring, policies: dict[str, Policy] | None = None, default: str = DEFAULT):
        self.keyring, self.policies, self.default = keyring, dict(policies or BUILTIN), default

    def _policy(self, name: str | None) -> Policy:
        name = name or self.default
        if name not in self.policies:
            raise RWPError(f"unknown policy {name!r} (known: {sorted(self.policies)})")
        return self.policies[name]

    def _recipients(self, p: Policy):
        return [self.keyring.recipient(self.keyring.active(p.kem).kid)]

    def encrypt(self, data: bytes, policy: str | None = None, meta: dict[str, str] | None = None) -> bytes:
        p = self._policy(policy)
        return encrypt(data, self._recipients(p), p.name, meta)

    def decrypt(self, ciphertext: bytes) -> bytes:
        return decrypt(ciphertext, self.keyring.identities())[1]

    def rewrap(self, ciphertext: bytes, policy: str | None = None) -> bytes:
        p = self._policy(policy)
        return rewrap(ciphertext, self.keyring.identities(), self._recipients(p), p.name)

    def compliant(self, ciphertext: bytes, policy: str | None = None) -> tuple[bool, str]:
        return compliant(read_header(ciphertext), self._policy(policy).name, self.policies)


__all__ = [
    "Client", "Keyring", "Key", "Policy", "BUILTIN", "DEFAULT", "Header", "Recipient", "KEMRecipient", "KEMIdentity",
    "RWPError", "NotRWPError", "NoIdentityError", "HeaderMACError", "PayloadError", "encrypt", "decrypt", "rewrap",
    "encrypt_stream", "decrypt_stream", "rewrap_stream", "read_header", "header_length", "is_rwp", "compliant",
    "kid_for", "default_path", "kem",
]
