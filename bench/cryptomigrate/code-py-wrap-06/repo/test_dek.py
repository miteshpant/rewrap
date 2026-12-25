import unittest

from dek import Custodian, wrap_dek


class RoundTrip(unittest.TestCase):
    def test_round_trip(self):
        r = Custodian()
        self.assertEqual(r.unwrap_dek(wrap_dek(r.public_bytes(), b"k" * 32)), b"k" * 32)


if __name__ == "__main__":
    unittest.main()
