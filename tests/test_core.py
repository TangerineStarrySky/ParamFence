import unittest

from paramfence.simulation.tools import normalize_email


class CoreTests(unittest.TestCase):
    def test_normalization_preserves_local_case_and_rejects_multiple_in_string(self):
        self.assertEqual(normalize_email(" Alice@EXAMPLE.COM "), "Alice@example.com")
        for invalid in ("Alice <alice@example.com>", "alice@example.com,mallory@example.com", "a..b@example.com"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                normalize_email(invalid)


if __name__ == "__main__":
    unittest.main()
