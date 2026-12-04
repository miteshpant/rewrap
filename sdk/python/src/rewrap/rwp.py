"""The RWP v1 ciphertext format (see spec/RWP-v1.md)."""

from __future__ import annotations

import base64
import hmac
import io
import json
import os
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import BinaryIO, Iterable, Sequence

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"RWP\x01"
AEAD = "AES-256-GCM"
DEFAULT_CHUNK = 64 * 1024
MIN_CHUNK, MAX_CHUNK = 16, 16 * 1024 * 1024
MAX_HEADER = 1 << 20
TAG, MAC, SALT, DEK = 16, 32, 16, 32


class RWPError(Exception):
    """Base class for RWP errors."""


class NotRWPError(RWPError):
    pass


class NoIdentityError(RWPError):
    pass


class HeaderMACError(RWPError):
    pass


class PayloadError(RWPError):
    pass


class NotForMe(Exception):
    """Raised by an identity when a recipient belongs to another key."""


@dataclass
class Recipient:
    type: str
    wrapped: bytes
    kid: str = ""
    enc: bytes = b""

    def to_json(self) -> dict:
        d = {"type": self.type}
        if self.kid:
            d["kid"] = self.kid
        if self.enc:
            d["enc"] = base64.b64encode(self.enc).decode()
        d["wrapped"] = base64.b64encode(self.wrapped).decode()
        return d


@dataclass
class Header:
    policy: str
    chunk: int
    salt: bytes
    recipients: list[Recipient]
    version: int = 1
    aead: str = AEAD
    created: str = ""
    meta: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> bytes:
        d = {"v": self.version, "policy": self.policy, "aead": self.aead, "chunk": self.chunk,
             "salt": base64.b64encode(self.salt).decode()}
        if self.created:
            d["created"] = self.created
        d["recipients"] = [r.to_json() for r in self.recipients]
        if self.meta:
            d["meta"] = self.meta
        return json.dumps(d, separators=(",", ":")).encode()


def _b64(v) -> bytes:
    return base64.b64decode(v) if v else b""


def _parse_header(js: bytes) -> Header:
    try:
        d = json.loads(js)
        h = Header(
            version=d.get("v"), policy=d.get("policy", ""), aead=d.get("aead"), chunk=d.get("chunk"),
            salt=_b64(d.get("salt")), created=d.get("created", ""), meta=d.get("meta") or {},
            recipients=[Recipient(type=r["type"], kid=r.get("kid", ""), enc=_b64(r.get("enc")), wrapped=_b64(r["wrapped"]))
                        for r in d.get("recipients") or []],
        )
    except (ValueError, KeyError, TypeError) as e:
        raise NotRWPError(f"rwp: bad header: {e}") from None
    if h.version != 1:
        raise RWPError(f"rwp: unsupported version {h.version}")
    if h.aead != AEAD:
        raise RWPError(f"rwp: unsupported AEAD {h.aead!r}")
    if not isinstance(h.chunk, int) or not MIN_CHUNK <= h.chunk <= MAX_CHUNK:
        raise RWPError("rwp: invalid chunk size")
    if len(h.salt) != SALT:
        raise RWPError("rwp: invalid salt")
    if not h.recipients:
        raise RWPError("rwp: no recipients")
    return h


def _derive(dek: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(dek)


def _header_mac(dek: bytes, salt: bytes, authed: bytes) -> bytes:
    return hmac.new(_derive(dek, salt, b"rewrap/v1/header"), authed, "sha256").digest()


def _nonce(counter: int, last: bool) -> bytes:
    return b"\x00\x00\x00" + struct.pack(">Q", counter) + (b"\x01" if last else b"\x00")


# ---------------------------------------------------------------- recipients


class KEMRecipient:
    """Wraps data keys to a KEM public key."""

    def __init__(self, scheme, kid: str, public: bytes):
        self.scheme, self.kid, self.public = scheme, kid, public

    def wrap(self, dek: bytes) -> Recipient:
        ss, enc = self.scheme.encapsulate(self.public)
        wrapped = AESGCM(ss).encrypt(b"\x00" * 12, dek, b"rewrap/v1/wrap/" + self.scheme.name.encode())
        return Recipient(type=self.scheme.name, kid=self.kid, enc=enc, wrapped=wrapped)


class KEMIdentity:
    """Unwraps data keys with a KEM private key."""

    def __init__(self, scheme, kid: str, private: bytes):
        self.scheme, self.kid, self.private = scheme, kid, private

    def unwrap(self, r: Recipient) -> bytes:
        if r.type != self.scheme.name or (self.kid and r.kid and r.kid != self.kid):
            raise NotForMe
        try:
            ss = self.scheme.decapsulate(self.private, r.enc)
            dek = AESGCM(ss).decrypt(b"\x00" * 12, r.wrapped, b"rewrap/v1/wrap/" + r.type.encode())
        except (ValueError, InvalidTag):
            raise NotForMe from None
        if len(dek) != DEK:
            raise NotForMe
        return dek


# ---------------------------------------------------------------- io helpers


def _read_exact(src: BinaryIO, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        b = src.read(n - len(buf))
        if not b:
            break
        buf += b
    return bytes(buf)


class _Peek:
    """Reader with one byte of lookahead."""

    def __init__(self, src: BinaryIO):
        self.src, self.carry = src, b""

    def read(self, n: int) -> bytes:
        out = self.carry + _read_exact(self.src, n - len(self.carry))
        self.carry = b""
        return out

    def at_eof(self) -> bool:
        if not self.carry:
            self.carry = _read_exact(self.src, 1)
        return not self.carry


def _write_header(dst: BinaryIO, h: Header, dek: bytes) -> None:
    js = h.to_json()
    if len(js) > MAX_HEADER:
        raise RWPError("rwp: header too large")
    authed = MAGIC + struct.pack(">I", len(js)) + js
    dst.write(authed + _header_mac(dek, h.salt, authed))


def _read_raw_header(src: BinaryIO) -> tuple[Header, bytes, bytes]:
    prefix = _read_exact(src, 8)
    if len(prefix) != 8 or prefix[:4] != MAGIC:
        raise NotRWPError("rwp: not an RWP v1 file")
    (n,) = struct.unpack(">I", prefix[4:])
    if n == 0 or n > MAX_HEADER:
        raise NotRWPError("rwp: not an RWP v1 file")
    js = _read_exact(src, n)
    mac = _read_exact(src, MAC)
    if len(js) != n or len(mac) != MAC:
        raise NotRWPError("rwp: truncated header")
    return _parse_header(js), prefix + js, mac


def _open_header(src: BinaryIO, identities: Sequence) -> tuple[Header, bytes]:
    h, authed, mac = _read_raw_header(src)
    for r in h.recipients:
        for ident in identities:
            try:
                dek = ident.unwrap(r)
            except NotForMe:
                continue
            if not hmac.compare_digest(mac, _header_mac(dek, h.salt, authed)):
                raise HeaderMACError("rwp: header authentication failed")
            return h, dek
    raise NoIdentityError("rwp: no identity can unwrap this file")


# ---------------------------------------------------------------- public API


def is_rwp(data: bytes) -> bool:
    return data[:4] == MAGIC


def header_length(data: bytes) -> int:
    """Byte offset where the payload starts."""
    if len(data) < 8 or not is_rwp(data):
        raise NotRWPError("rwp: not an RWP v1 file")
    (n,) = struct.unpack(">I", data[4:8])
    return 8 + n + MAC


def read_header(data: bytes | BinaryIO) -> Header:
    """Parse the header without keys. Not authenticated: inventory only."""
    src = io.BytesIO(data) if isinstance(data, (bytes, bytearray)) else data
    return _read_raw_header(src)[0]


def encrypt_stream(src: BinaryIO, dst: BinaryIO, recipients: Iterable, policy: str,
                   meta: dict[str, str] | None = None, chunk_size: int = DEFAULT_CHUNK) -> None:
    recipients = list(recipients)
    if not recipients:
        raise RWPError("rwp: at least one recipient is required")
    if not MIN_CHUNK <= chunk_size <= MAX_CHUNK:
        raise RWPError("rwp: chunk size out of range")
    dek, salt = os.urandom(DEK), os.urandom(SALT)
    h = Header(policy=policy, chunk=chunk_size, salt=salt, meta=dict(meta or {}),
               created=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               recipients=[r.wrap(dek) for r in recipients])
    _write_header(dst, h, dek)
    aead = AESGCM(_derive(dek, salt, b"rewrap/v1/payload"))
    rd = _Peek(src)
    counter = 0
    while True:
        chunk = rd.read(chunk_size)
        last = len(chunk) < chunk_size or rd.at_eof()
        dst.write(aead.encrypt(_nonce(counter, last), chunk, None))
        if last:
            return
        counter += 1


def decrypt_stream(src: BinaryIO, dst: BinaryIO, identities: Sequence) -> Header:
    """Decrypt chunk by chunk. On error, discard anything already written."""
    h, dek = _open_header(src, identities)
    aead = AESGCM(_derive(dek, h.salt, b"rewrap/v1/payload"))
    rd = _Peek(src)
    counter = 0
    while True:
        chunk = rd.read(h.chunk + TAG)
        last = len(chunk) < h.chunk + TAG or rd.at_eof()
        if len(chunk) < TAG or (last and len(chunk) == TAG and counter > 0):
            raise PayloadError("rwp: payload truncated")
        try:
            dst.write(aead.decrypt(_nonce(counter, last), chunk, None))
        except InvalidTag:
            raise PayloadError("rwp: payload authentication failed") from None
        if last:
            return h
        counter += 1


def rewrap_stream(src: BinaryIO, dst: BinaryIO, identities: Sequence, recipients: Iterable, policy: str,
                  meta: dict[str, str] | None = None) -> None:
    """Replace recipients and policy; the payload is copied unchanged."""
    recipients = list(recipients)
    if not recipients:
        raise RWPError("rwp: at least one recipient is required")
    old, dek = _open_header(src, identities)
    h = Header(policy=policy, chunk=old.chunk, salt=old.salt, created=old.created,
               meta=old.meta if meta is None else dict(meta), recipients=[r.wrap(dek) for r in recipients])
    _write_header(dst, h, dek)
    while True:
        b = src.read(1 << 20)
        if not b:
            return
        dst.write(b)


def encrypt(plaintext: bytes, recipients: Iterable, policy: str, meta: dict[str, str] | None = None,
            chunk_size: int = DEFAULT_CHUNK) -> bytes:
    out = io.BytesIO()
    encrypt_stream(io.BytesIO(plaintext), out, recipients, policy, meta, chunk_size)
    return out.getvalue()


def decrypt(ciphertext: bytes, identities: Sequence) -> tuple[Header, bytes]:
    out = io.BytesIO()
    h = decrypt_stream(io.BytesIO(ciphertext), out, identities)
    return h, out.getvalue()


def rewrap(ciphertext: bytes, identities: Sequence, recipients: Iterable, policy: str,
           meta: dict[str, str] | None = None) -> bytes:
    out = io.BytesIO()
    rewrap_stream(io.BytesIO(ciphertext), out, identities, recipients, policy, meta)
    return out.getvalue()
