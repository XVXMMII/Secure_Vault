"""TOTP helpers for Secure Vault entries."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse


def normalize_secret(secret: str) -> bytes:
    value = secret.strip()
    if value.lower().startswith("otpauth://"):
        value = parse_otpauth_uri(value)["secret"]
    value = "".join(value.split()).replace("-", "").upper()
    if not value:
        raise ValueError("TOTP secret is empty")
    padding = "=" * ((8 - len(value) % 8) % 8)
    try:
        return base64.b32decode(value + padding, casefold=True)
    except Exception as exc:
        raise ValueError("Invalid TOTP secret") from exc


def parse_otpauth_uri(uri: str) -> dict:
    parsed = urlparse(uri.strip())
    if parsed.scheme.lower() != "otpauth" or parsed.netloc.lower() != "totp":
        raise ValueError("Only otpauth://totp URIs are supported")
    query = parse_qs(parsed.query)
    secret = query.get("secret", [""])[0]
    normalize_secret(secret)
    return {
        "label": unquote(parsed.path.lstrip("/")),
        "issuer": query.get("issuer", [""])[0],
        "secret": secret,
        "algorithm": query.get("algorithm", ["SHA1"])[0].upper(),
        "digits": int(query.get("digits", ["6"])[0]),
        "period": int(query.get("period", ["30"])[0]),
    }


def generate_totp(
    secret: str,
    timestamp: int | None = None,
    digits: int = 6,
    period: int = 30,
    algorithm: str = "SHA1",
) -> str:
    if secret.strip().lower().startswith("otpauth://"):
        parsed = parse_otpauth_uri(secret)
        digits = parsed["digits"]
        period = parsed["period"]
        algorithm = parsed["algorithm"]
    if digits not in (6, 8) or period <= 0:
        raise ValueError("Invalid TOTP parameters")
    digest = getattr(hashlib, algorithm.lower(), None)
    if digest is None or algorithm.upper() not in {"SHA1", "SHA256", "SHA512"}:
        raise ValueError("Unsupported TOTP algorithm")
    counter = int(time.time() if timestamp is None else timestamp) // period
    message = struct.pack(">Q", counter)
    digest_bytes = hmac.new(normalize_secret(secret), message, digest).digest()
    offset = digest_bytes[-1] & 0x0F
    binary = struct.unpack(">I", digest_bytes[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(binary % (10 ** digits)).zfill(digits)


def generate_secret(length: int = 20) -> str:
    if length < 10:
        raise ValueError("TOTP secret is too short")
    return base64.b32encode(secrets.token_bytes(length)).decode("ascii").rstrip("=")


def build_otpauth_uri(secret: str, label: str, issuer: str = "") -> str:
    normalized = base64.b32encode(normalize_secret(secret)).decode("ascii").rstrip("=")
    query = {"secret": normalized}
    if issuer:
        query["issuer"] = issuer
    return f"otpauth://totp/{quote(label)}?{urlencode(query)}"
