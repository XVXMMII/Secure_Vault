import json
import unittest

from server.auth import AuthManager, InvalidAuthConfiguration


class AuthTests(unittest.TestCase):
    def test_user_token_is_scoped_to_vault(self):
        token = "a" * 40
        manager = AuthManager(users_json=json.dumps({
            "alice": {"token": token, "vault_ids": ["alice-personal"]},
        }))
        self.assertEqual(manager.authorize(token, "alice-personal").user_id, "alice")
        with self.assertRaises(PermissionError):
            manager.authorize(token, "bob-personal")

    def test_short_token_is_rejected(self):
        with self.assertRaises(InvalidAuthConfiguration):
            AuthManager(users_json=json.dumps({
                "alice": {"token": "short", "vault_ids": ["alice-personal"]},
            }))


if __name__ == "__main__":
    unittest.main()
