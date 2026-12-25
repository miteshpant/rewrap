import unittest

from envelope import Owner, seal


class RoundTrip(unittest.TestCase):
    def test_round_trip(self):
        r = Owner()
        self.assertEqual(r.open(seal(r.public_key_bytes(), b"k" * 32)), b"k" * 32)


if __name__ == "__main__":
    unittest.main()
