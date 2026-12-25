import unittest

from wrap import Recipient, wrap


class WrapTest(unittest.TestCase):
    def test_round_trip(self):
        r = Recipient()
        self.assertEqual(r.unwrap(wrap(r.public_bytes(), b"k" * 32)), b"k" * 32)

    def test_wrong_key(self):
        a, b = Recipient(), Recipient()
        with self.assertRaises(Exception):
            b.unwrap(wrap(a.public_bytes(), b"k" * 32))


if __name__ == "__main__":
    unittest.main()
