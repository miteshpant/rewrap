import unittest

from session import Party, initiate


class Agree(unittest.TestCase):
    def test_both_sides_agree(self):
        p = Party()
        key, msg = initiate(p.public_bytes())
        self.assertEqual(p.accept(msg), key)


if __name__ == "__main__":
    unittest.main()
