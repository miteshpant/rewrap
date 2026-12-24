import unittest

from release import Signer, verify


class SignVerify(unittest.TestCase):
    def test_sign_verify(self):
        s = Signer()
        self.assertTrue(verify(s.public_bytes(), b"release 1.0", s.sign(b"release 1.0")))
        self.assertFalse(verify(s.public_bytes(), b"release 1.1", s.sign(b"release 1.0")))


if __name__ == "__main__":
    unittest.main()
