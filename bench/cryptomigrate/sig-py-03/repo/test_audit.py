import unittest

from audit import Notary, check


class SignVerify(unittest.TestCase):
    def test_sign_verify(self):
        s = Notary()
        self.assertTrue(check(s.public_bytes(), b"release 1.0", s.attest(b"release 1.0")))
        self.assertFalse(check(s.public_bytes(), b"release 1.1", s.attest(b"release 1.0")))


if __name__ == "__main__":
    unittest.main()
