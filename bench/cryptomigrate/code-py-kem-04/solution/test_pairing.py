import unittest

from pairing import Device, pair


class Agree(unittest.TestCase):
    def test_both_sides_agree(self):
        p = Device()
        key, msg = pair(p.public_bytes())
        self.assertEqual(p.complete(msg), key)


if __name__ == "__main__":
    unittest.main()
