import unittest

from keywrap import Recipient, wrap


class RoundTrip(unittest.TestCase):
    def test_round_trip(self):
        r = Recipient()
        self.assertEqual(r.unwrap(wrap(r.public_bytes(), b"k" * 32)), b"k" * 32)


if __name__ == "__main__":
    unittest.main()
