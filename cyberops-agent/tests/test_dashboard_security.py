"""Framework-independent CSRF and loopback settings checks."""

import unittest

from cyberops.api.app import browser_mutation_allowed


class BrowserMutationSecurityTests(unittest.TestCase):
    def test_same_origin_requires_per_process_token(self):
        self.assertTrue(browser_mutation_allowed("http://127.0.0.1:8765", "127.0.0.1:8765",
                                                 "http", "csrf-value", "csrf-value"))
        self.assertFalse(browser_mutation_allowed("http://127.0.0.1:8765", "127.0.0.1:8765",
                                                  "http", "", "csrf-value"))

    def test_cross_origin_and_token_reuse_rejected(self):
        self.assertFalse(browser_mutation_allowed("http://evil.example", "127.0.0.1:8765",
                                                  "http", "csrf-value", "csrf-value"))
        self.assertFalse(browser_mutation_allowed("http://127.0.0.1:8765", "127.0.0.1:8765",
                                                  "http", "other", "csrf-value"))

    def test_non_browser_api_request_keeps_existing_contract(self):
        self.assertTrue(browser_mutation_allowed("", "127.0.0.1:8765", "http", "", "csrf-value"))


if __name__ == "__main__":
    unittest.main()
