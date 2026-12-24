import unittest

from handshake import Peer, start


class Agree(unittest.TestCase):
    def test_both_sides_agree(self):
        p = Peer()
        key, msg = start(p.public_key_bytes())
        self.assertEqual(p.finish(msg), key)


if __name__ == "__main__":
    unittest.main()
