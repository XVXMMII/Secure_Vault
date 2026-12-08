import unittest

from client.totp import generate_totp, parse_otpauth_uri


class TotpTests(unittest.TestCase):
    def test_rfc6238_sha1_vector(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(generate_totp(secret, timestamp=59), "287082")

    def test_otpauth_uri(self):
        uri = "otpauth://totp/Example:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example"
        parsed = parse_otpauth_uri(uri)
        self.assertEqual(parsed["issuer"], "Example")
        self.assertEqual(generate_totp(uri, timestamp=59), "287082")


if __name__ == "__main__":
    unittest.main()
