import unittest

from backups import Restorer, seal_key


class RoundTrip(unittest.TestCase):
    def test_round_trip(self):
        r = Restorer()
        self.assertEqual(r.open_key(seal_key(r.public_bytes(), b"k" * 32)), b"k" * 32)


if __name__ == "__main__":
    unittest.main()
