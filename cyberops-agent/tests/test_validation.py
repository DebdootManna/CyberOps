import unittest

from cyberops.errors import ValidationError
from cyberops.validation.target import parse_target, resolve_and_check

PUBLIC = "93.184.216.34"  # example.com-class public address


def resolver_returning(*addrs):
    return lambda host, port: list(addrs)


class ParseTargetTests(unittest.TestCase):
    def test_bare_host(self):
        t = parse_target("Example.COM")
        self.assertEqual(t.hostname, "example.com")
        self.assertEqual(t.port, 443)
        self.assertEqual(t.https_url(), "https://example.com/")

    def test_trailing_dot_logged(self):
        t = parse_target("example.com.")
        self.assertTrue(t.had_trailing_dot)
        self.assertEqual(t.hostname, "example.com")

    def test_rejects_credentials_fragment_query_and_bad_port(self):
        for bad in ["https://user:pass@example.com/", "https://example.com/#frag",
                    "https://example.com/?q=1", "https://example.com:8443/",
                    "ftp://example.com/", "-oProxyCommand=x", "exam ple.com",
                    "https://exam_ple.com/", ""]:
            with self.assertRaises(ValidationError, msg=bad):
                parse_target(bad, allow_path=True)

    def test_path_only_when_allowed(self):
        with self.assertRaises(ValidationError):
            parse_target("https://example.com/admin")
        t = parse_target("https://example.com/admin", allow_path=True)
        self.assertEqual(t.path, "/admin")

    def test_punycode_flagged(self):
        t = parse_target("xn--nxasmq6b.example")
        self.assertTrue(t.had_punycode)

    def test_ipv6_literal_with_port(self):
        t = parse_target("[2001:4860:4860::8888]:443")
        self.assertEqual(t.hostname, "2001:4860:4860::8888")
        self.assertEqual(t.port, 443)
        with self.assertRaises(ValidationError):
            parse_target("[2001:4860:4860::8888]:22")


class ResolveCheckTests(unittest.TestCase):
    def test_public_ok(self):
        t = parse_target("example.com")
        self.assertEqual(resolve_and_check(t, resolver=resolver_returning(PUBLIC)), [PUBLIC])

    def test_blocks_metadata_and_private(self):
        t = parse_target("example.com")
        for ip in ["169.254.169.254", "10.0.0.5", "192.168.1.1", "127.0.0.1",
                   "100.64.0.1", "224.0.0.1", "0.0.0.0", "::1", "fe80::1"]:
            with self.assertRaises(ValidationError, msg=ip):
                resolve_and_check(t, resolver=resolver_returning(ip))

    def test_one_bad_address_blocks_all(self):
        t = parse_target("example.com")
        with self.assertRaises(ValidationError):
            resolve_and_check(t, resolver=resolver_returning(PUBLIC, "10.0.0.1"))

    def test_lab_opt_in_permits_loopback_but_never_metadata(self):
        t = parse_target("localhost")
        self.assertEqual(
            resolve_and_check(t, allow_private_lab=True, resolver=resolver_returning("127.0.0.1")),
            ["127.0.0.1"])
        with self.assertRaises(ValidationError):
            resolve_and_check(parse_target("example.com"), allow_private_lab=True,
                              resolver=resolver_returning("169.254.169.254"))

    def test_ip_literal_no_resolution(self):
        t = parse_target(PUBLIC)
        self.assertEqual(resolve_and_check(t), [PUBLIC])
        with self.assertRaises(ValidationError):
            resolve_and_check(parse_target("127.0.0.1"))


if __name__ == "__main__":
    unittest.main()
