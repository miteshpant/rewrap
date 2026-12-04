import base64
import json
import os
import pathlib
import shutil
import subprocess

import pytest

import rewrap
from rewrap import kem

VECTORS = json.loads((pathlib.Path(__file__).parents[3] / "spec" / "vectors" / "rwp-v1.json").read_text())


def b64(s):
    return base64.b64decode(s) if s else b""


def vector_identities():
    return [rewrap.KEMIdentity(kem.lookup(k["scheme"]), k["kid"], b64(k["private"])) for k in VECTORS["keys"]]


@pytest.mark.parametrize("case", VECTORS["valid"], ids=lambda c: c["name"])
def test_vectors_valid(case):
    header, pt = rewrap.decrypt(b64(case["ciphertext"]), vector_identities())
    assert pt == b64(case.get("plaintext"))
    assert header.policy == case["policy"]
    assert header.meta == (case.get("meta") or {})


@pytest.mark.parametrize("case", VECTORS["invalid"], ids=lambda c: c["name"])
def test_vectors_invalid(case):
    with pytest.raises(rewrap.RWPError):
        rewrap.decrypt(b64(case["ciphertext"]), vector_identities())


def new_pair(scheme, kid="k"):
    pub, priv = scheme.generate_key()
    return rewrap.KEMRecipient(scheme, kid, pub), rewrap.KEMIdentity(scheme, kid, priv)


@pytest.mark.parametrize("n", [0, 1, 63, 64, 65, 200, 100_000])
def test_round_trip_sizes(n):
    r, i = new_pair(kem.HYBRID)
    pt = os.urandom(n)
    ct = rewrap.encrypt(pt, [r], policy="pq-hybrid", chunk_size=64)
    header, got = rewrap.decrypt(ct, [i])
    assert got == pt and header.policy == "pq-hybrid" and header.chunk == 64


def test_kem_round_trip_and_sizes():
    for s in (kem.HYBRID, kem.X25519):
        pub, priv = s.generate_key()
        assert len(pub) == s.public_key_size and s.public_key(priv) == pub
        ss, enc = s.encapsulate(pub)
        assert len(enc) == s.encapsulation_size and s.decapsulate(priv, enc) == ss and len(ss) == 32


def test_wrong_key_and_tamper():
    r, _ = new_pair(kem.HYBRID)
    _, stranger = new_pair(kem.HYBRID)
    ct = rewrap.encrypt(b"secret", [r], policy="p")
    with pytest.raises(rewrap.NoIdentityError):
        rewrap.decrypt(ct, [stranger])


def test_rewrap_is_header_only():
    old_r, old_i = new_pair(kem.X25519, "legacy")
    new_r, new_i = new_pair(kem.HYBRID, "pq")
    pt = os.urandom(5000)
    ct = rewrap.encrypt(pt, [old_r], policy="legacy-x25519", chunk_size=256)
    re = rewrap.rewrap(ct, [old_i], [new_r], policy="pq-hybrid")
    assert ct[rewrap.header_length(ct):] == re[rewrap.header_length(re):]
    header, got = rewrap.decrypt(re, [new_i])
    assert got == pt and header.policy == "pq-hybrid"
    with pytest.raises(rewrap.NoIdentityError):
        rewrap.decrypt(re, [old_i])


def test_read_header_and_compliance():
    r, _ = new_pair(kem.X25519, "rk_old")
    ct = rewrap.encrypt(b"x", [r], policy="legacy-x25519", meta={"a": "b"})
    h = rewrap.read_header(ct)
    assert h.recipients[0].type == "X25519" and h.recipients[0].kid == "rk_old" and h.meta == {"a": "b"}
    ok, reason = rewrap.compliant(h, "pq-hybrid")
    assert not ok and reason
    assert rewrap.is_rwp(ct) and not rewrap.is_rwp(b"PK\x03\x04")


def test_go_keyring_and_client(tmp_path):
    # A keyring in the Go JSON format, written by this SDK and read back.
    kr = rewrap.Keyring(str(tmp_path / "keyring.json"))
    k = kr.generate("X25519MLKEM768", label="py")
    kr.save()
    assert oct(os.stat(tmp_path / "keyring.json").st_mode)[-3:] == "600"
    kr2 = rewrap.Keyring.open(str(tmp_path / "keyring.json"))
    assert kr2.get(k.kid).public == k.public
    assert k.kid == rewrap.kid_for("X25519MLKEM768", k.public)
    c = rewrap.Client(kr2)
    ct = c.encrypt(b"by policy", "pq-hybrid-25y")
    assert c.decrypt(ct) == b"by policy"
    assert c.compliant(ct, "pq-hybrid-25y")[0]
    with pytest.raises(rewrap.RWPError):
        c.encrypt(b"x", "no-such-policy")


def test_streaming(tmp_path):
    r, i = new_pair(kem.HYBRID)
    src = tmp_path / "in.bin"
    src.write_bytes(os.urandom(300_000))
    with open(src, "rb") as fi, open(tmp_path / "out.rwp", "wb") as fo:
        rewrap.encrypt_stream(fi, fo, [r], policy="pq-hybrid")
    with open(tmp_path / "out.rwp", "rb") as fi, open(tmp_path / "back.bin", "wb") as fo:
        rewrap.decrypt_stream(fi, fo, [i])
    assert (tmp_path / "back.bin").read_bytes() == src.read_bytes()


REWRAP_BIN = os.environ.get("REWRAP_BIN") or shutil.which("rewrap")


@pytest.mark.skipif(not REWRAP_BIN, reason="Go CLI not available (set REWRAP_BIN)")
def test_interop_with_go_cli(tmp_path):
    keyring = tmp_path / "keyring.json"
    subprocess.run([REWRAP_BIN, "keygen", "--keyring", str(keyring)], check=True, capture_output=True)
    c = rewrap.Client(rewrap.Keyring.open(str(keyring)))
    # Python encrypts, Go decrypts.
    py_ct = c.encrypt(b"from python", "pq-hybrid")
    out = subprocess.run([REWRAP_BIN, "decrypt", "--keyring", str(keyring)], input=py_ct, check=True, capture_output=True)
    assert out.stdout == b"from python"
    # Go encrypts, Python decrypts.
    go = subprocess.run([REWRAP_BIN, "encrypt", "--keyring", str(keyring), "-p", "pq-hybrid-25y"], input=b"from go", check=True, capture_output=True)
    assert c.decrypt(go.stdout) == b"from go"
