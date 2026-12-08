"""
Secure Vault Sync Server.
Stores only opaque client-encrypted envelopes. Put behind HTTPS in production.
"""
import base64
import binascii
from collections import defaultdict, deque
import hashlib
import json
import os
import re
import sqlite3
from threading import Lock
from time import monotonic
from datetime import datetime, timezone
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

try:
    from .auth import AuthManager, InvalidAuthConfiguration
except ImportError:
    from auth import AuthManager, InvalidAuthConfiguration

DB_PATH = os.getenv("VAULT_DB", "vault_sync.db")
API_TOKEN = os.getenv("VAULT_API_TOKEN", "")
USERS_JSON = os.getenv("VAULT_USERS_JSON", "")
MAX_ENVELOPE_BYTES = 4 * 1024 * 1024
RATE_LIMIT_WINDOW_SECONDS = 60
RATE_LIMIT_MAX_REQUESTS = 60
_rate_lock = Lock()
_rate_events = defaultdict(deque)
app = FastAPI(title="Secure Vault Sync API", version="1.0.0")
try:
    AUTH = AuthManager(API_TOKEN, USERS_JSON)
except InvalidAuthConfiguration as exc:
    raise RuntimeError(f"Invalid authentication configuration: {exc}") from exc

class PutRequest(BaseModel):
    expected_version: int = Field(ge=0)
    envelope: dict

def _check_rate_limit(client_id: str):
    now = monotonic()
    with _rate_lock:
        events = _rate_events[client_id]
        while events and now - events[0] >= RATE_LIMIT_WINDOW_SECONDS:
            events.popleft()
        if len(events) >= RATE_LIMIT_MAX_REQUESTS:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - events[0])))
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded",
                headers={"Retry-After": str(retry_after)},
            )
        events.append(now)


def authorize(authorization: str | None, client_id: str, vault_id: str):
    _check_rate_limit(client_id)
    if not AUTH.configured:
        raise HTTPException(status_code=503, detail="Server token is not configured")
    supplied = (authorization or "").removeprefix("Bearer ").strip()
    try:
        AUTH.authorize(supplied, vault_id)
    except PermissionError as exc:
        if str(exc) == "Vault access denied":
            raise HTTPException(status_code=403, detail="Vault access denied") from exc
        raise HTTPException(status_code=401, detail="Unauthorized")

def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vaults (
                vault_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                envelope TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vault_history (
                vault_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                envelope_hash TEXT NOT NULL,
                PRIMARY KEY(vault_id, version),
                UNIQUE(vault_id, envelope_hash)
            )
        """)
        rows = conn.execute("SELECT vault_id,version,envelope FROM vaults").fetchall()
        conn.executemany(
            "INSERT OR IGNORE INTO vault_history(vault_id,version,envelope_hash) VALUES(?,?,?)",
            [
                (row["vault_id"], row["version"], hashlib.sha256(row["envelope"].encode("utf-8")).hexdigest())
                for row in rows
            ],
        )


def validate_envelope(envelope: dict) -> str:
    required = {"format", "kdf", "salt", "nonce", "ciphertext"}
    if not isinstance(envelope, dict) or not required.issubset(envelope.keys()):
        raise HTTPException(status_code=400, detail="Invalid encrypted envelope")
    envelope_format = envelope.get("format")
    if type(envelope_format) is not int or envelope_format not in {1, 2}:
        raise HTTPException(status_code=400, detail="Unsupported envelope")
    if envelope.get("kdf") != "argon2id":
        raise HTTPException(status_code=400, detail="Unsupported envelope")

    if envelope_format == 2:
        required_v2 = {"kdf_params", "wrap_nonce", "wrapped_key"}
        if not required_v2.issubset(envelope.keys()):
            raise HTTPException(status_code=400, detail="Invalid encrypted envelope")
        params = envelope.get("kdf_params")
        required_params = ("time_cost", "memory_cost", "parallelism", "hash_len")
        if not isinstance(params, dict) or any(type(params.get(key)) is not int for key in required_params):
            raise HTTPException(status_code=400, detail="Invalid KDF parameters")
        if not 1 <= params["time_cost"] <= 10 or not 32768 <= params["memory_cost"] <= 1048576:
            raise HTTPException(status_code=400, detail="Invalid KDF parameters")
        if not 1 <= params["parallelism"] <= 8 or params["hash_len"] != 32:
            raise HTTPException(status_code=400, detail="Invalid KDF parameters")

    decoded_lengths = {"salt": 16, "nonce": 12, "wrap_nonce": 12}
    fields = ("salt", "nonce", "ciphertext")
    if envelope_format == 2:
        fields += ("wrap_nonce", "wrapped_key")
    for name in fields:
        value = envelope.get(name)
        if not isinstance(value, str):
            raise HTTPException(status_code=400, detail="Invalid encrypted envelope")
        try:
            decoded = base64.b64decode(value.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeError):
            raise HTTPException(status_code=400, detail="Invalid encrypted envelope")
        if name in decoded_lengths and len(decoded) != decoded_lengths[name]:
            raise HTTPException(status_code=400, detail="Invalid encrypted envelope")
        if name in {"ciphertext", "wrapped_key"} and len(decoded) < 16:
            raise HTTPException(status_code=400, detail="Invalid encrypted envelope")

    encoded = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > MAX_ENVELOPE_BYTES:
        raise HTTPException(status_code=413, detail="Encrypted envelope is too large")
    return encoded

@app.on_event("startup")
def startup():
    init_db()

@app.get("/health")
def health():
    return {"status": "ok"}

@app.get("/v1/vaults/{vault_id}")
def get_vault(vault_id: str, request: Request, authorization: str | None = Header(default=None)):
    client_id = request.client.host if request.client else "unknown"
    authorize(authorization, client_id, vault_id)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", vault_id):
        raise HTTPException(status_code=400, detail="Invalid vault_id")
    with db() as conn:
        row = conn.execute("SELECT version,envelope,updated_at FROM vaults WHERE vault_id=?", (vault_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Vault not found")
    return {"version": row["version"], "envelope": json.loads(row["envelope"]), "updated_at": row["updated_at"]}

@app.put("/v1/vaults/{vault_id}")
def put_vault(vault_id: str, body: PutRequest, request: Request, authorization: str | None = Header(default=None)):
    client_id = request.client.host if request.client else "unknown"
    authorize(authorization, client_id, vault_id)
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", vault_id):
        raise HTTPException(status_code=400, detail="Invalid vault_id")
    encoded = validate_envelope(body.envelope)
    envelope_hash = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT version FROM vaults WHERE vault_id=?", (vault_id,)).fetchone()
        current = row["version"] if row else 0
        if current != body.expected_version:
            raise HTTPException(status_code=409, detail={"current_version": current})
        seen = conn.execute(
            "SELECT 1 FROM vault_history WHERE vault_id=? AND envelope_hash=?",
            (vault_id, envelope_hash),
        ).fetchone()
        if seen is not None:
            raise HTTPException(status_code=409, detail="Envelope replay detected")
        new_version = current + 1
        conn.execute("""
            INSERT INTO vaults(vault_id,version,envelope,updated_at)
            VALUES(?,?,?,?)
            ON CONFLICT(vault_id) DO UPDATE SET
              version=excluded.version,
              envelope=excluded.envelope,
              updated_at=excluded.updated_at
        """, (vault_id, new_version, encoded, now))
        conn.execute(
            "INSERT INTO vault_history(vault_id,version,envelope_hash) VALUES(?,?,?)",
            (vault_id, new_version, envelope_hash),
        )
    return {"version": new_version, "updated_at": now}
