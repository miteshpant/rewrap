import unittest

from tokens import Issuer, encrypt_token


class RoundTrip(unittest.TestCase):
    def test_round_trip(self):
        r = Issuer()
        self.assertEqual(r.decrypt_token(encrypt_token(r.public_bytes(), b"k" * 32)), b"k" * 32)


if __name__ == "__main__":
    unittest.main()
