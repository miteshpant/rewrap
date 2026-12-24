import unittest

from manifest import Publisher, verify_manifest


class SignVerify(unittest.TestCase):
    def test_sign_verify(self):
        s = Publisher()
        self.assertTrue(verify_manifest(s.public_key_bytes(), b"release 1.0", s.sign_manifest(b"release 1.0")))
        self.assertFalse(verify_manifest(s.public_key_bytes(), b"release 1.1", s.sign_manifest(b"release 1.0")))


if __name__ == "__main__":
    unittest.main()
