import unittest

from vault import Keyholder, protect


class RoundTrip(unittest.TestCase):
    def test_round_trip(self):
        r = Keyholder()
        self.assertEqual(r.unprotect(protect(r.export_public(), b"k" * 32)), b"k" * 32)


if __name__ == "__main__":
    unittest.main()
