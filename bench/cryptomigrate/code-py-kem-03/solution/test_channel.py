import unittest

from channel import Endpoint, open_channel


class Agree(unittest.TestCase):
    def test_both_sides_agree(self):
        p = Endpoint()
        key, msg = open_channel(p.public_bytes())
        self.assertEqual(p.accept_channel(msg), key)


if __name__ == "__main__":
    unittest.main()
