import unittest

from updates import Vendor, verify_update


class SignVerify(unittest.TestCase):
    def test_sign_verify(self):
        s = Vendor()
        self.assertTrue(verify_update(s.public_bytes(), b"release 1.0", s.sign_update(b"release 1.0")))
        self.assertFalse(verify_update(s.public_bytes(), b"release 1.1", s.sign_update(b"release 1.0")))


if __name__ == "__main__":
    unittest.main()
