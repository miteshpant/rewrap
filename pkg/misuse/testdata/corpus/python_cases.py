# Labelled Python misuse cases: each expected finding carries a want comment
# on its line; everything else must stay quiet.
import hashlib
import os
import random
import secrets
import ssl

import requests
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.PublicKey import RSA
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KEY_BITS = 1024
ITERATIONS = 1000
STATIC_IV = b"\x00" * 16


# Positive: ECB with cryptography
def ecb1(key):
    return Cipher(algorithms.AES(key), modes.ECB())  # want "py-ecb-mode"


# Positive: ECB with PyCryptodome
def ecb2(key):
    return AES.new(key, AES.MODE_ECB)  # want "py-ecb-mode"


# Negative: GCM with a fresh nonce
def gcm(key):
    nonce = os.urandom(12)
    return AES.new(key, AES.MODE_GCM, nonce=nonce)


# Positive: fixed IV through a constant
def cbc_fixed(key):
    return Cipher(algorithms.AES(key), modes.CBC(STATIC_IV))  # want "py-static-iv"


# Positive: fixed nonce literal
def gcm_fixed(key):
    return AES.new(key, AES.MODE_GCM, nonce=b"123456789012")  # want "py-static-iv"


# Negative: random IV
def cbc_random(key):
    iv = os.urandom(16)
    return Cipher(algorithms.AES(key), modes.CBC(iv))


# Positive: hardcoded key
def hard_key():
    return AESGCM(b"0123456789abcdef0123456789abcdef")  # want "py-hardcoded-key"


# Positive: hardcoded Fernet key
def hard_fernet():
    return Fernet(b"sxJx0V5wX2yyPZ5c3Eo4rM0kVq0r2tq8c3n8zQ2Xxk0=")  # want "py-hardcoded-key"


# Negative: key from the environment
def env_key():
    return AESGCM(os.environ["DATA_KEY"].encode()[:32])


# Positive: RSA-1024 through a constant
def weak_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)  # want "py-weak-rsa"


# Positive: PyCryptodome RSA-1024
def weak_rsa2():
    return RSA.generate(1024)  # want "py-weak-rsa"


# Positive: DSA-1024
def weak_dsa():
    return dsa.generate_private_key(key_size=1024)  # want "py-weak-rsa"


# Negative: RSA-3072
def ok_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


# Positive: verify=False
def fetch(url):
    return requests.get(url, verify=False)  # want "py-tls-insecure"


# Positive: unverified context
def ctx():
    return ssl._create_unverified_context()  # want "py-tls-insecure"


# Positive: hostname check off
def ctx2():
    c = ssl.create_default_context()
    c.check_hostname = False  # want "py-tls-insecure"
    return c


# Negative: a private CA
def fetch_ca(url):
    return requests.get(url, verify="/etc/ssl/corp-ca.pem")


# Positive: few PBKDF2 iterations through a constant
def kdf1(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw, salt, ITERATIONS)  # want "py-weak-kdf"


# Positive: PBKDF2HMAC with 10000 iterations
def kdf2(salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=10000)  # want "py-weak-kdf"


# Positive: PyCryptodome PBKDF2 default count
def kdf3(pw, salt):
    return PBKDF2(pw, salt, dkLen=32)  # want "py-weak-kdf"


# Negative: enough iterations
def kdf_ok(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)


# Positive: token from the random module
def token():
    session_token = "".join(random.choice("abcdef0123456789") for _ in range(32))  # want "py-insecure-random"
    return session_token


# Negative: random for a non-secret
def shuffle(items):
    jitter = random.random()
    return jitter


# Negative: secrets module
def token_ok():
    api_key = secrets.token_urlsafe(32)
    return api_key


# Negative: suppressed on purpose
def legacy(key):
    return AES.new(key, AES.MODE_ECB)  # rewrap:ignore py-ecb-mode test vector for a legacy format
