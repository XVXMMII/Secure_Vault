"""Per-user bearer-token authorization for the sync server."""
import hashlib
import hmac
import json
from dataclasses import dataclass


class InvalidAuthConfiguration(ValueError):
    pass


@dataclass(frozen=True)
class Identity:
    user_id: str
    vault_ids: frozenset[str]

    def can_access(self, vault_id: str) -> bool:
        return "*" in self.vault_ids or vault_id in self.vault_ids


class AuthManager:
    def __init__(self, legacy_token: str = "", users_json: str = ""):
        self._tokens: dict[str, Identity] = {}
        if users_json.strip():
            self._load_users(users_json)
        elif legacy_token:
            if len(legacy_token) < 32:
                raise InvalidAuthConfiguration("API tokens must be at least 32 characters")
            self._tokens[self._hash(legacy_token)] = Identity("legacy", frozenset({"*"}))

    @staticmethod
    def _hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _load_users(self, users_json: str):
        try:
            users = json.loads(users_json)
        except json.JSONDecodeError as exc:
            raise InvalidAuthConfiguration("VAULT_USERS_JSON is not valid JSON") from exc
        if not isinstance(users, dict) or not users:
            raise InvalidAuthConfiguration("VAULT_USERS_JSON must be a non-empty object")
        for user_id, config in users.items():
            if not isinstance(user_id, str) or not isinstance(config, dict):
                raise InvalidAuthConfiguration("Invalid user configuration")
            token = config.get("token", "")
            token_hash_value = config.get("token_sha256", "")
            if not isinstance(token_hash_value, str):
                raise InvalidAuthConfiguration(f"Invalid token hash for user {user_id}")
            token_hash = token_hash_value.lower()
            if token:
                if not isinstance(token, str) or len(token) < 32:
                    raise InvalidAuthConfiguration("API tokens must be at least 32 characters")
                token_hash = self._hash(token)
            if len(token_hash) != 64 or any(char not in "0123456789abcdef" for char in token_hash):
                raise InvalidAuthConfiguration(f"Invalid token hash for user {user_id}")
            vault_ids = config.get("vault_ids", [])
            if (
                not isinstance(vault_ids, list)
                or not vault_ids
                or any(not isinstance(vault_id, str) for vault_id in vault_ids)
            ):
                raise InvalidAuthConfiguration(f"vault_ids is required for user {user_id}")
            if token_hash in self._tokens:
                raise InvalidAuthConfiguration("Duplicate API token")
            self._tokens[token_hash] = Identity(user_id, frozenset(vault_ids))

    @property
    def configured(self) -> bool:
        return bool(self._tokens)

    def authenticate(self, token: str) -> Identity | None:
        token_hash = self._hash(token)
        for stored_hash, identity in self._tokens.items():
            if hmac.compare_digest(token_hash, stored_hash):
                return identity
        return None

    def authorize(self, token: str, vault_id: str) -> Identity:
        identity = self.authenticate(token)
        if identity is None:
            raise PermissionError("Unauthorized")
        if not identity.can_access(vault_id):
            raise PermissionError("Vault access denied")
        return identity
