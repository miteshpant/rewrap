"""Local keyring, file-compatible with the Go implementation (~/.rewrap/keyring.json)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone

from . import kem
from .rwp import KEMIdentity, KEMRecipient, RWPError


def kid_for(scheme: str, public: bytes) -> str:
    return "rk_" + hashlib.sha256(scheme.encode() + b"\x00" + public).hexdigest()[:16]


def default_path() -> str:
    return os.environ.get("REWRAP_KEYRING") or os.path.join(os.path.expanduser("~"), ".rewrap", "keyring.json")


@dataclass
class Key:
    kid: str
    scheme: str
    public: bytes
    private: bytes = b""
    label: str = ""
    created: str = ""
    status: str = "active"


class Keyring:
    def __init__(self, path: str, keys: list[Key] | None = None):
        self.path, self.keys = path, keys or []

    @classmethod
    def open(cls, path: str | None = None) -> "Keyring":
        path = path or default_path()
        if not os.path.exists(path):
            return cls(path)
        with open(path) as f:
            d = json.load(f)
        keys = []
        for k in d.get("keys") or []:
            key = Key(kid=k["kid"], scheme=k["scheme"], public=base64.b64decode(k["public"]),
                      private=base64.b64decode(k.get("private") or ""), label=k.get("label", ""),
                      created=k.get("created", ""), status=k.get("status", "active"))
            scheme = kem.lookup(key.scheme)
            if kid_for(key.scheme, key.public) != key.kid:
                raise RWPError(f"keyring: key {key.kid}: KID does not match public key")
            if key.private and scheme.public_key(key.private) != key.public:
                raise RWPError(f"keyring: key {key.kid}: private key does not match")
            keys.append(key)
        return cls(path, keys)

    def save(self) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), mode=0o700, exist_ok=True)
        out = {"version": 1, "keys": []}
        for k in self.keys:
            d = {"kid": k.kid, "scheme": k.scheme}
            if k.label:
                d["label"] = k.label
            d["public"] = base64.b64encode(k.public).decode()
            if k.private:
                d["private"] = base64.b64encode(k.private).decode()
            d.update(created=k.created, status=k.status)
            out["keys"].append(d)
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(out, f, indent=2)
        os.replace(tmp, self.path)

    def generate(self, scheme: str = kem.HYBRID.name, label: str = "") -> Key:
        pub, priv = kem.lookup(scheme).generate_key()
        k = Key(kid=kid_for(scheme, pub), scheme=scheme, public=pub, private=priv, label=label,
                created=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.keys.append(k)
        return k

    def get(self, kid: str) -> Key:
        for k in self.keys:
            if k.kid == kid:
                return k
        raise RWPError(f"keyring: unknown key {kid!r}")

    def active(self, scheme: str) -> Key:
        for k in reversed(self.keys):
            if k.scheme == scheme and k.status == "active" and k.private:
                return k
        raise RWPError(f"keyring: no active {scheme} key (run `rewrap keygen`)")

    def recipient(self, kid: str) -> KEMRecipient:
        k = self.get(kid)
        return KEMRecipient(kem.lookup(k.scheme), k.kid, k.public)

    def identities(self) -> list[KEMIdentity]:
        return [KEMIdentity(kem.lookup(k.scheme), k.kid, k.private) for k in self.keys if k.private]
