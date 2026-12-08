"""
Secure Vault - Windows Password Manager
Client-side encryption: AES-256-GCM + Argon2id.
The sync server receives only the encrypted vault envelope.
"""
import base64
import ctypes
import getpass
import json
import os
import re
import secrets
import shutil
import string
import subprocess
import threading
import time
from ctypes import wintypes
from pathlib import Path
from tkinter import Menu, messagebox, simpledialog
from urllib.parse import urlsplit

import customtkinter as ctk
import requests
from argon2.low_level import hash_secret_raw, Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from entry_io import export_entries_csv, import_entries_csv
    from totp import generate_totp
except ImportError:
    from client.entry_io import export_entries_csv, import_entries_csv
    from client.totp import generate_totp

LEGACY_APP_DIR = Path(os.getenv("APPDATA", str(Path.home()))) / "SecureVault"
APP_DIR = Path(os.getenv("LOCALAPPDATA", str(Path.home()))) / "SecureVault"
try:
    APP_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    APP_DIR = LEGACY_APP_DIR
    APP_DIR.mkdir(parents=True, exist_ok=True)
if APP_DIR != LEGACY_APP_DIR:
    for _filename in ("vault.json", "config.json"):
        _source = LEGACY_APP_DIR / _filename
        _target = APP_DIR / _filename
        if not _target.exists() and _source.exists():
            try:
                shutil.copy2(_source, _target)
            except OSError:
                pass
VAULT_FILE = APP_DIR / "vault.json"
CONFIG_FILE = APP_DIR / "config.json"
KDF_TIME = 3
KDF_MEMORY = 131072      # KiB (128 MiB)
KDF_PARALLELISM = 2
KEY_LEN = 32
CURRENT_KDF_PARAMS = {
    "time_cost": KDF_TIME,
    "memory_cost": KDF_MEMORY,
    "parallelism": KDF_PARALLELISM,
    "hash_len": KEY_LEN,
}
LEGACY_KDF_PARAMS = {
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 2,
    "hash_len": 32,
}
AUTOLOCK_SECONDS = 60
DPAPI_ENTROPY = b"SecureVault-config-v1"

def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")

def b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


def _harden_windows_path(path: Path, directory: bool = False):
    if os.name != "nt":
        return
    try:
        principal = subprocess.run(
            ["whoami"], capture_output=True, text=True, check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout.strip()
    except Exception:
        principal = getpass.getuser()
    permission = f"{principal}:(OI)(CI)F" if directory else f"{principal}:F"
    system_permission = "SYSTEM:(OI)(CI)F" if directory else "SYSTEM:F"
    result = subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", permission, system_permission],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode != 0:
        raise OSError(result.stderr.strip() or "Unable to harden Windows ACL")


def _cleanup_legacy_file(filename: str):
    if APP_DIR == LEGACY_APP_DIR:
        return
    try:
        (LEGACY_APP_DIR / filename).unlink()
    except FileNotFoundError:
        pass


def _dpapi_protect(value: str, description: str = "SecureVault secret") -> str:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is unavailable")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.restype = wintypes.BOOL
    raw = value.encode("utf-8")
    entropy = ctypes.create_string_buffer(DPAPI_ENTROPY)
    input_buffer = ctypes.create_string_buffer(raw)
    entropy_blob = _DataBlob(len(DPAPI_ENTROPY), ctypes.cast(entropy, ctypes.POINTER(ctypes.c_byte)))
    input_blob = _DataBlob(len(raw), ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_byte)))
    output_blob = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(input_blob),
        description,
        ctypes.byref(entropy_blob),
        None,
        None,
        0,
        ctypes.byref(output_blob),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        protected = ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        kernel32.LocalFree(output_blob.pbData)
    return b64e(protected)


def _dpapi_unprotect(value: str) -> str:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is unavailable")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    raw = b64d(value)
    entropy = ctypes.create_string_buffer(DPAPI_ENTROPY)
    input_buffer = ctypes.create_string_buffer(raw)
    entropy_blob = _DataBlob(len(DPAPI_ENTROPY), ctypes.cast(entropy, ctypes.POINTER(ctypes.c_byte)))
    input_blob = _DataBlob(len(raw), ctypes.cast(input_buffer, ctypes.POINTER(ctypes.c_byte)))
    output_blob = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(input_blob),
        None,
        ctypes.byref(entropy_blob),
        None,
        None,
        0,
        ctypes.byref(output_blob),
    )
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        plaintext = ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        kernel32.LocalFree(output_blob.pbData)
    return plaintext.decode("utf-8")

def normalize_kdf_params(params: dict) -> dict:
    required = ("time_cost", "memory_cost", "parallelism", "hash_len")
    if not isinstance(params, dict) or any(type(params.get(key)) is not int for key in required):
        raise ValueError("Invalid KDF parameters")
    if not 1 <= params["time_cost"] <= 10:
        raise ValueError("Invalid KDF time cost")
    if not 32768 <= params["memory_cost"] <= 1048576:
        raise ValueError("Invalid KDF memory cost")
    if not 1 <= params["parallelism"] <= 8:
        raise ValueError("Invalid KDF parallelism")
    if params["hash_len"] != KEY_LEN:
        raise ValueError("Invalid KDF hash length")
    return {key: params[key] for key in required}


def derive_key(password: str, salt: bytes, params: dict | None = None) -> bytes:
    params = normalize_kdf_params(params or CURRENT_KDF_PARAMS)
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params["time_cost"],
        memory_cost=params["memory_cost"],
        parallelism=params["parallelism"],
        hash_len=params["hash_len"],
        type=Type.ID,
    )


def envelope_aad(envelope: dict) -> bytes:
    header = {
        "format": envelope["format"],
        "kdf": envelope["kdf"],
        "kdf_params": envelope["kdf_params"],
        "salt": envelope["salt"],
        "wrap_nonce": envelope["wrap_nonce"],
        "nonce": envelope["nonce"],
    }
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_vault(data: dict, password: str) -> dict:
    salt = secrets.token_bytes(16)
    wrap_nonce = secrets.token_bytes(12)
    nonce = secrets.token_bytes(12)
    kdf_params = normalize_kdf_params(CURRENT_KDF_PARAMS)
    key = derive_key(password, salt, kdf_params)
    data_key = secrets.token_bytes(KEY_LEN)
    plaintext = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    envelope = {
        "format": 2,
        "kdf": "argon2id",
        "kdf_params": kdf_params,
        "salt": b64e(salt),
        "wrap_nonce": b64e(wrap_nonce),
        "nonce": b64e(nonce),
    }
    aad = envelope_aad(envelope)
    envelope["wrapped_key"] = b64e(AESGCM(key).encrypt(wrap_nonce, data_key, aad))
    envelope["ciphertext"] = b64e(AESGCM(data_key).encrypt(nonce, plaintext, aad))
    return envelope

def _decrypt_vault_legacy(envelope: dict, password: str) -> dict:
    if envelope.get("format") != 1 or envelope.get("kdf") != "argon2id":
        raise ValueError("Định dạng kho mật khẩu không được hỗ trợ.")
    key = derive_key(password, b64d(envelope["salt"]), LEGACY_KDF_PARAMS)
    plaintext = AESGCM(key).decrypt(
        b64d(envelope["nonce"]), b64d(envelope["ciphertext"]), b"SecureVault-v1"
    )
    result = json.loads(plaintext.decode("utf-8"))
    if not isinstance(result, dict) or not isinstance(result.get("entries"), list):
        raise ValueError("Dữ liệu kho mật khẩu không hợp lệ.")
    return result

def decrypt_vault(envelope: dict, password: str) -> dict:
    if envelope.get("format") == 1:
        return _decrypt_vault_legacy(envelope, password)
    if envelope.get("format") != 2 or envelope.get("kdf") != "argon2id":
        raise ValueError("Unsupported vault format")
    kdf_params = normalize_kdf_params(envelope["kdf_params"])
    key = derive_key(password, b64d(envelope["salt"]), kdf_params)
    aad = envelope_aad(envelope)
    data_key = AESGCM(key).decrypt(
        b64d(envelope["wrap_nonce"]), b64d(envelope["wrapped_key"]), aad
    )
    if len(data_key) != KEY_LEN:
        raise ValueError("Invalid vault data key")
    plaintext = AESGCM(data_key).decrypt(
        b64d(envelope["nonce"]), b64d(envelope["ciphertext"]), aad
    )
    result = json.loads(plaintext.decode("utf-8"))
    if not isinstance(result, dict) or not isinstance(result.get("entries"), list):
        raise ValueError("Invalid vault data")
    return result


def load_config():
    if CONFIG_FILE.exists():
        try:
            stored = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            config = {
                "server_url": stored.get("server_url", ""),
                "vault_id": stored.get("vault_id", "personal"),
                "api_token": "",
                "lock_on_minimize": bool(stored.get("lock_on_minimize", False)),
            }
            protected = stored.get("api_token_protected", "")
            if protected:
                try:
                    config["api_token"] = _dpapi_unprotect(protected)
                    _cleanup_legacy_file("config.json")
                except Exception:
                    pass
            elif stored.get("api_token"):
                # Migrate the legacy plaintext token on the next successful save.
                config["api_token"] = stored["api_token"]
                if os.name == "nt":
                    try:
                        save_config(config)
                        _cleanup_legacy_file("config.json")
                    except Exception:
                        pass
            return config
        except Exception:
            pass
    return {"server_url": "", "vault_id": "personal", "api_token": "", "lock_on_minimize": False}

def save_config(config):
    stored = {
        "server_url": config.get("server_url", ""),
        "vault_id": config.get("vault_id", "personal"),
        "lock_on_minimize": bool(config.get("lock_on_minimize", False)),
    }
    token = config.get("api_token", "")
    if os.name == "nt":
        stored["api_token_protected"] = _dpapi_protect(token) if token else ""
    else:
        stored["api_token"] = token
    atomic_write_text(CONFIG_FILE, json.dumps(stored, indent=2))
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError:
        pass


def atomic_write_text(path: Path, text: str):
    temp = path.with_suffix(path.suffix + ".tmp")
    try:
        _harden_windows_path(path.parent, directory=True)
        with temp.open("w", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        _harden_windows_path(temp)
        os.replace(temp, path)
        _harden_windows_path(path)
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def decode_local_state(stored: dict) -> dict:
    protected = stored.get("local_protected")
    if protected:
        decoded = json.loads(_dpapi_unprotect(protected))
        if not isinstance(decoded, dict):
            raise ValueError("Invalid local vault state")
        return decoded
    return stored


def encode_local_state(state: dict) -> dict:
    if os.name == "nt":
        return {
            "storage_format": 2,
            "local_protected": _dpapi_protect(
                json.dumps(state, ensure_ascii=False, separators=(",", ":")),
                "SecureVault local vault",
            ),
        }
    return state


def enable_clipboard_editing(widget):
    target = getattr(widget, "_entry", widget)

    def select_all(_event=None):
        target.select_range(0, "end")
        target.icursor("end")
        return "break"

    def copy(_event=None):
        target.event_generate("<<Copy>>")
        return "break"

    def paste(_event=None):
        target.event_generate("<<Paste>>")
        return "break"

    def cut(_event=None):
        target.event_generate("<<Cut>>")
        return "break"

    def context_menu(event):
        target.focus_set()
        menu = Menu(target, tearoff=False)
        menu.add_command(label="Cut", command=cut)
        menu.add_command(label="Copy", command=copy)
        menu.add_command(label="Paste", command=paste)
        menu.add_separator()
        menu.add_command(label="Select all", command=select_all)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    target.bind("<Control-KeyPress-a>", select_all, add="+")
    target.bind("<Control-KeyPress-c>", copy, add="+")
    target.bind("<Control-KeyPress-v>", paste, add="+")
    target.bind("<Control-KeyPress-x>", cut, add="+")
    target.bind("<Control-Insert>", copy, add="+")
    target.bind("<Shift-Insert>", paste, add="+")
    target.bind("<Button-3>", context_menu, add="+")

def random_password(length=20, symbols=True):
    alphabet = string.ascii_letters + string.digits
    if symbols:
        alphabet += "!@#$%^&*()-_=+[]{};:,.?"
    # Ensure at least one character from each class, then cryptographically shuffle.
    pools = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        pools.append("!@#$%^&*()-_=+[]{};:,.?")
    chars = [secrets.choice(pool) for pool in pools]
    chars += [secrets.choice(alphabet) for _ in range(max(0, length - len(chars)))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)

class SyncClient:
    def __init__(self, config):
        self.config = config

    def headers(self):
        token = self.config.get("api_token", "")
        return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    def endpoint(self):
        url = self.config.get("server_url", "").rstrip("/")
        vault_id = self.config.get("vault_id", "personal")
        if not url or not self.config.get("api_token"):
            raise RuntimeError("Chưa cấu hình máy chủ đồng bộ và API token.")
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").lower()
        except ValueError as exc:
            raise RuntimeError("Invalid Sync Server URL.") from exc
        local_hosts = {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme not in {"https", "http"} or not parsed.netloc or parsed.query or parsed.fragment:
            raise RuntimeError("Invalid Sync Server URL.")
        if parsed.scheme == "http" and host not in local_hosts:
            raise RuntimeError("HTTPS is required for remote sync.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", vault_id):
            raise RuntimeError("Invalid vault ID.")
        return f"{url}/v1/vaults/{vault_id}"

    def get(self):
        response = requests.get(self.endpoint(), headers=self.headers(), timeout=15)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.json()

    def put(self, envelope, expected_version):
        response = requests.put(
            self.endpoint(),
            headers=self.headers(),
            json={"expected_version": expected_version, "envelope": envelope},
            timeout=15,
        )
        if response.status_code == 409:
            raise RuntimeError("SYNC_CONFLICT")
        response.raise_for_status()
        return response.json()

class VaultApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.title("Secure Vault")
        self.geometry("1040x680")
        self.minsize(850, 560)
        self.config_data = load_config()
        self.password = None
        self.vault = None
        self.envelope = None
        self.version = 0
        self.sync_pending = False
        self.classification_filter = "Tất cả"
        self.classification_expanded = {"Công việc": True, "Cá nhân": True}
        self._clipboard_clear_id = None
        self.last_activity = time.time()
        self.locked = True
        self._last_window_state = self.state()
        self._build_lock_screen()
        self.bind_all("<Key>", self._touch, add="+")
        self.bind_all("<Button>", self._touch, add="+")
        self.after(1000, self._autolock_check)

    def _touch(self, _event=None):
        self.last_activity = time.time()

    def _clear(self):
        for child in self.winfo_children():
            child.destroy()

    def _build_lock_screen(self):
        self._clear()
        frame = ctk.CTkFrame(self, corner_radius=18)
        frame.pack(expand=True, padx=30, pady=30)
        ctk.CTkLabel(frame, text="🔐 SECURE VAULT", font=ctk.CTkFont(size=28, weight="bold")).pack(padx=45, pady=(35, 8))
        ctk.CTkLabel(frame, text="Kho lưu trữ mật khẩu được mã hóa trên thiết bị", text_color="gray").pack(pady=(0, 22))
        self.master_entry = ctk.CTkEntry(frame, placeholder_text="Master Password", show="●", width=330, height=42)
        self.master_entry.pack(padx=35, pady=8)
        enable_clipboard_editing(self.master_entry)
        self.master_entry.bind("<Return>", lambda _e: self._unlock())
        label = "Tạo kho mới" if not VAULT_FILE.exists() else "Mở khóa"
        ctk.CTkButton(frame, text=label, command=self._unlock, width=330, height=42).pack(padx=35, pady=10)
        ctk.CTkButton(frame, text="Cấu hình đồng bộ", command=self._settings_dialog, fg_color="transparent", border_width=1, width=330).pack(padx=35, pady=(4, 30))
        self.status = ctk.CTkLabel(frame, text="Không gửi Master Password lên máy chủ.", text_color="gray")
        self.status.pack(pady=(0, 15))

    def _unlock(self):
        password = self.master_entry.get()
        if len(password) < 10:
            messagebox.showwarning("Master Password", "Hãy dùng Master Password có ít nhất 10 ký tự.")
            return
        try:
            if VAULT_FILE.exists():
                stored = json.loads(VAULT_FILE.read_text(encoding="utf-8"))
                local = decode_local_state(stored)
                self.version = int(local.get("sync_version", 0))
                # Legacy vault files have no durable sync flag; treat them as
                # pending once so an unknown local change is not silently lost.
                self.sync_pending = bool(local.get("sync_pending", "sync_pending" not in local))
                self.envelope = local["envelope"]
                self.vault = decrypt_vault(self.envelope, password)
                self.password = password
                if self.envelope.get("format") == 1:
                    self.sync_pending = True
                if "local_protected" not in stored or self.envelope.get("format") == 1:
                    self._save_local()
                _cleanup_legacy_file("vault.json")
            else:
                self.password = password
                self.vault = {"entries": [], "created_at": int(time.time())}
                self.envelope = encrypt_vault(self.vault, password)
                self.version = 0
                self.sync_pending = True
                self._save_local()
            self.password = password
            self.locked = False
            self.last_activity = time.time()
            self._build_main()
        except Exception:
            messagebox.showerror("Không thể mở kho", "Master Password không đúng hoặc dữ liệu bị lỗi.")
            return

    def _save_local(self):
        self.envelope = encrypt_vault(self.vault, self.password)
        state = {
            "sync_version": self.version,
            "sync_pending": self.sync_pending,
            "envelope": self.envelope,
        }
        atomic_write_text(VAULT_FILE, json.dumps(encode_local_state(state), ensure_ascii=False))
        try:
            os.chmod(VAULT_FILE, 0o600)
        except OSError:
            pass

    def _build_main(self):
        self._clear()
        header = ctk.CTkFrame(self, corner_radius=12)
        header.pack(fill="x", padx=18, pady=(18, 10))
        ctk.CTkLabel(header, text="SECURE VAULT", font=ctk.CTkFont(size=22, weight="bold")).pack(side="left", padx=18, pady=14)
        ctk.CTkButton(header, text="Đồng bộ", command=self._sync, width=100).pack(side="right", padx=8)
        ctk.CTkButton(header, text="Khóa ngay", command=self._lock, fg_color="#8b3030", hover_color="#672323", width=100).pack(side="right", padx=8)
        ctk.CTkButton(header, text="Cài đặt", command=self._settings_dialog, fg_color="transparent", border_width=1, width=90).pack(side="right", padx=8)

        toolbar = ctk.CTkFrame(self, fg_color="transparent")
        toolbar.pack(fill="x", padx=18, pady=5)
        self.search = ctk.CTkEntry(toolbar, placeholder_text="Tìm website, tài khoản, danh mục...", width=300)
        self.search.pack(side="left", padx=(0, 8))
        enable_clipboard_editing(self.search)
        self.search.bind("<KeyRelease>", lambda _e: self._render_entries())
        ctk.CTkButton(toolbar, text="Thêm mới", command=self._entry_dialog, width=145).pack(side="left", padx=5)
        ctk.CTkButton(toolbar, text="Tạo mật khẩu", command=self._generator_dialog, fg_color="#286b50", hover_color="#1e503c", width=125).pack(side="left", padx=5)
        ctk.CTkButton(toolbar, text="Nhập CSV", command=self._import_csv, fg_color="transparent", border_width=1, width=90).pack(side="left", padx=5)
        ctk.CTkButton(toolbar, text="Xuất CSV", command=self._export_csv, fg_color="transparent", border_width=1, width=90).pack(side="left", padx=5)
        ctk.CTkButton(toolbar, text="Backup", command=self._backup, fg_color="transparent", border_width=1, width=85).pack(side="right", padx=5)

        classification_bar = ctk.CTkFrame(self, fg_color="transparent")
        classification_bar.pack(fill="x", padx=18, pady=(2, 0))
        ctk.CTkLabel(classification_bar, text="Phân loại:").pack(side="left", padx=(0, 8))
        self.classification_buttons = {}
        for classification in ("Tất cả", "Công việc", "Cá nhân"):
            button = ctk.CTkButton(
                classification_bar,
                text=classification,
                width=105,
                command=lambda value=classification: self._set_classification_filter(value),
            )
            button.pack(side="left", padx=3)
            self.classification_buttons[classification] = button
        ctk.CTkButton(toolbar, text="Khôi phục", command=self._restore, fg_color="transparent", border_width=1, width=85).pack(side="right", padx=5)

        self.list_frame = ctk.CTkScrollableFrame(self, label_text="Tài khoản đã lưu")
        self.list_frame.pack(fill="both", expand=True, padx=18, pady=(8, 12))
        self.footer = ctk.CTkLabel(self, text="Dữ liệu được mã hóa cục bộ • Auto-lock sau 1 phút", text_color="gray")
        self.footer.pack(pady=(0, 10))
        self._render_entries()

    def _classification_for_entry(self, entry):
        classification = entry.get("classification")
        if classification in {"Công việc", "Cá nhân"}:
            return classification
        legacy_category = entry.get("category")
        if legacy_category in {"Công việc", "Cá nhân"}:
            return legacy_category
        return "Cá nhân"

    def _category_for_entry(self, entry):
        category = entry.get("category", "Khác")
        if "classification" not in entry and category in {"Công việc", "Cá nhân"}:
            return "Khác"
        return category

    def _set_classification_filter(self, classification):
        self.classification_filter = classification
        if classification in self.classification_expanded:
            self.classification_expanded[classification] = True
        self._render_entries()

    def _toggle_classification(self, classification):
        self.classification_expanded[classification] = not self.classification_expanded[classification]
        self._render_entries()

    def _update_classification_buttons(self):
        for classification, button in getattr(self, "classification_buttons", {}).items():
            if classification == self.classification_filter:
                button.configure(fg_color="#1f6aa5", hover_color="#144870")
            else:
                button.configure(fg_color="transparent", hover_color="#333333")

    def _render_entries(self):
        for child in self.list_frame.winfo_children():
            child.destroy()
        self._update_classification_buttons()
        query = self.search.get().lower().strip() if hasattr(self, "search") else ""
        entries = self.vault.get("entries", [])
        filtered = []
        for entry in entries:
            searchable = " ".join(
                str(entry.get(key, ""))
                for key in ("title", "username", "classification", "category", "url", "notes")
            ).lower()
            classification = self._classification_for_entry(entry)
            if query not in searchable:
                continue
            if self.classification_filter != "Tất cả" and classification != self.classification_filter:
                continue
            filtered.append(entry)

        groups = {"Công việc": [], "Cá nhân": []}
        for entry in filtered:
            groups[self._classification_for_entry(entry)].append(entry)

        if not filtered:
            ctk.CTkLabel(
                self.list_frame,
                text="Chưa có tài khoản phù hợp. Nhấn 'Thêm mới' để bắt đầu.",
                text_color="gray",
            ).pack(pady=30)
            return

        for classification in ("Công việc", "Cá nhân"):
            group_entries = groups[classification]
            if not group_entries:
                continue
            section = ctk.CTkFrame(self.list_frame, fg_color="transparent")
            section.pack(fill="x", padx=5, pady=(5, 2))
            expanded = self.classification_expanded[classification]
            arrow = "▼" if expanded else "▶"
            ctk.CTkButton(
                section,
                text=f"{arrow}  {classification} ({len(group_entries)})",
                anchor="w",
                height=36,
                fg_color="#3b3b3b",
                hover_color="#4a4a4a",
                command=lambda value=classification: self._toggle_classification(value),
            ).pack(fill="x")
            if not expanded:
                continue
            body = ctk.CTkFrame(section, fg_color="transparent")
            body.pack(fill="x")
            for entry in group_entries:
                card = ctk.CTkFrame(body, corner_radius=10)
                card.pack(fill="x", padx=5, pady=5)
                info = ctk.CTkFrame(card, fg_color="transparent")
                info.pack(side="left", fill="x", expand=True, padx=12, pady=9)
                ctk.CTkLabel(
                    info,
                    text=entry.get("title", "(Không tên)"),
                    font=ctk.CTkFont(size=16, weight="bold"),
                ).pack(anchor="w")
                ctk.CTkLabel(
                    info,
                    text=f'{self._category_for_entry(entry)}  •  {entry.get("username", "")}  •  {entry.get("url", "")}',
                    text_color="gray",
                ).pack(anchor="w")
                ctk.CTkButton(
                    card,
                    text="Xem / Sửa",
                    width=95,
                    command=lambda e=entry: self._entry_dialog(e),
                ).pack(side="right", padx=10)
                ctk.CTkButton(
                    card,
                    text="Copy",
                    width=65,
                    command=lambda e=entry: self._copy_password(e),
                ).pack(side="right", padx=4)
                if entry.get("totp_secret"):
                    ctk.CTkButton(
                        card,
                        text="TOTP",
                        width=65,
                        command=lambda e=entry: self._copy_totp(e),
                    ).pack(side="right", padx=4)

    def _render_entries_legacy(self):
        for child in self.list_frame.winfo_children():
            child.destroy()
        query = self.search.get().lower().strip() if hasattr(self, "search") else ""
        entries = self.vault.get("entries", [])
        filtered = [e for e in entries if query in " ".join(str(e.get(k, "")) for k in ("title","username","classification","category","url","notes")).lower()]
        if not filtered:
            ctk.CTkLabel(self.list_frame, text="Chưa có tài khoản phù hợp. Nhấn 'Thêm mới' để bắt đầu.", text_color="gray").pack(pady=30)
        for entry in filtered:
            card = ctk.CTkFrame(self.list_frame, corner_radius=10)
            card.pack(fill="x", padx=5, pady=5)
            info = ctk.CTkFrame(card, fg_color="transparent")
            info.pack(side="left", fill="x", expand=True, padx=12, pady=9)
            ctk.CTkLabel(info, text=entry.get("title","(Không tên)"), font=ctk.CTkFont(size=16, weight="bold")).pack(anchor="w")
            ctk.CTkLabel(info, text=f'{entry.get("classification", "Cá nhân")}  •  {entry.get("category","Khác")}  •  {entry.get("username","")}  •  {entry.get("url","")}', text_color="gray").pack(anchor="w")
            ctk.CTkButton(card, text="Xem / Sửa", width=95, command=lambda e=entry: self._entry_dialog(e)).pack(side="right", padx=10)
            ctk.CTkButton(card, text="Copy", width=65, command=lambda e=entry: self._copy_password(e)).pack(side="right", padx=4)

    def _reauthenticate(self):
        if self.locked or not self.envelope:
            return False
        password = simpledialog.askstring(
            "Xác thực lại",
            "Nhập Master Password để xem mật khẩu này:",
            show="*",
            parent=self,
        )
        if not password:
            return False
        try:
            decrypt_vault(self.envelope, password)
        except Exception:
            messagebox.showerror("Xác thực thất bại", "Master Password không đúng.", parent=self)
            return False
        self.last_activity = time.time()
        return True

    def _entry_dialog(self, entry=None):
        if entry is not None and not self._reauthenticate():
            return
        entry = entry or {}
        win = ctk.CTkToplevel(self)
        win.title("Thông tin tài khoản")
        win.geometry("480x700")
        win.transient(self)
        win.grab_set()
        fields = {}
        specs = [
            ("title", "Tên dịch vụ / website"),
            ("username", "Tên đăng nhập"),
            ("password", "Mật khẩu"),
            ("url", "Website / URL"),
            ("notes", "Ghi chú"),
            ("totp_secret", "TOTP secret / otpauth URI"),
        ]
        for key, label in specs:
            ctk.CTkLabel(win, text=label).pack(anchor="w", padx=22, pady=(12,2))
            field = ctk.CTkEntry(win, width=420, show="●" if key in {"password", "totp_secret"} else "")
            field.pack(padx=22)
            enable_clipboard_editing(field)
            field.insert(0, entry.get(key,""))
            fields[key] = field
        ctk.CTkLabel(win, text="Phân loại").pack(anchor="w", padx=22, pady=(12,2))
        classification = ctk.CTkOptionMenu(win, values=["Cá nhân", "Công việc"])
        classification.pack(anchor="w", padx=22)
        classification.set(entry.get("classification", "Cá nhân"))

        ctk.CTkLabel(win, text="Danh mục").pack(anchor="w", padx=22, pady=(12,2))
        category_values = ["Website", "Email", "VPN", "Server", "Database", "Ngân hàng", "Mạng xã hội", "Khác"]
        category = ctk.CTkOptionMenu(win, values=category_values)
        category.pack(anchor="w", padx=22)
        category_value = entry.get("category", "Website")
        category.set(category_value if category_value in category_values else "Khác")
        show_var = ctk.BooleanVar(value=False)
        def toggle():
            fields["password"].configure(show="" if show_var.get() else "●")
        ctk.CTkCheckBox(win, text="Hiện mật khẩu", variable=show_var, command=toggle).pack(anchor="w", padx=22, pady=10)
        def save():
            data = {k: v.get() for k,v in fields.items()}
            data["classification"] = classification.get()
            data["category"] = category.get()
            if data["totp_secret"].strip():
                try:
                    generate_totp(data["totp_secret"].strip())
                except Exception:
                    messagebox.showwarning("TOTP", "TOTP secret hoặc otpauth URI không hợp lệ.", parent=win)
                    return
            if not data["title"].strip() or not data["password"]:
                messagebox.showwarning("Thiếu dữ liệu", "Tên dịch vụ và mật khẩu không được để trống.", parent=win)
                return
            if entry and entry in self.vault["entries"]:
                entry.update(data)
            else:
                data["id"] = secrets.token_hex(8)
                self.vault["entries"].append(data)
            self.sync_pending = True
            self._save_local()
            self._render_entries()
            win.destroy()
        buttons = ctk.CTkFrame(win, fg_color="transparent")
        buttons.pack(fill="x", padx=22, pady=18)
        ctk.CTkButton(buttons, text="Lưu", command=save).pack(side="left", expand=True, fill="x", padx=4)
        if entry:
            def delete():
                if messagebox.askyesno("Xóa tài khoản", "Bạn chắc chắn muốn xóa bản ghi này?", parent=win):
                    self.vault["entries"].remove(entry)
                    self.sync_pending = True
                    self._save_local()
                    self._render_entries()
                    win.destroy()
            ctk.CTkButton(buttons, text="Xóa", command=delete, fg_color="#8b3030").pack(side="left", expand=True, fill="x", padx=4)

    def _copy_password(self, entry):
        if not self._reauthenticate():
            return
        self.clipboard_clear()
        self.clipboard_append(entry.get("password",""))
        self.update()
        self.footer.configure(text="Đã sao chép mật khẩu • Hãy xóa clipboard sau khi sử dụng")
        if self._clipboard_clear_id is not None:
            self.after_cancel(self._clipboard_clear_id)
        self._clipboard_clear_id = self.after(20000, self._clear_clipboard)

    def _copy_totp(self, entry):
        if not self._reauthenticate():
            return
        try:
            code = generate_totp(entry.get("totp_secret", ""))
        except Exception:
            messagebox.showerror("TOTP", "Không thể tạo mã TOTP.")
            return
        self.clipboard_clear()
        self.clipboard_append(code)
        self.update()
        self.footer.configure(text="Đã sao chép mã TOTP • Clipboard sẽ tự xóa sau 20 giây")
        if self._clipboard_clear_id is not None:
            self.after_cancel(self._clipboard_clear_id)
        self._clipboard_clear_id = self.after(20000, self._clear_clipboard)

    def _clear_clipboard(self):
        self._clipboard_clear_id = None
        try:
            self.clipboard_clear()
            self.footer.configure(text="Clipboard đã được xóa (nếu ứng dụng còn quyền sở hữu).")
        except Exception:
            pass

    def _generator_dialog(self):
        win = ctk.CTkToplevel(self)
        win.title("Password Generator")
        win.geometry("430x280")
        win.transient(self)
        win.grab_set()
        ctk.CTkLabel(win, text="Độ dài mật khẩu").pack(pady=(18,3))
        length = ctk.CTkSlider(win, from_=12, to=64, number_of_steps=52)
        length.set(24)
        length.pack(fill="x", padx=28)
        result = ctk.CTkEntry(win, width=360)
        result.pack(pady=18)
        enable_clipboard_editing(result)
        def generate():
            result.delete(0, "end")
            result.insert(0, random_password(int(length.get())))
        ctk.CTkButton(win, text="Tạo mật khẩu", command=generate).pack(pady=5)
        ctk.CTkButton(win, text="Copy", command=lambda: (self.clipboard_clear(), self.clipboard_append(result.get()))).pack(pady=5)
        generate()

    def _export_csv(self):
        from tkinter import filedialog
        if not self._reauthenticate():
            return
        if not messagebox.askyesno(
            "Xuất CSV",
            "CSV sẽ chứa password dạng plaintext. Chỉ lưu vào nơi an toàn. Tiếp tục?",
            parent=self,
        ):
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[("CSV file", "*.csv")],
        )
        if not path:
            return
        try:
            export_entries_csv(self.vault.get("entries", []), path)
            messagebox.showinfo("Xuất CSV", "Đã xuất dữ liệu. Hãy xóa file CSV plaintext sau khi sử dụng.")
        except Exception as exc:
            messagebox.showerror("Xuất CSV", f"Không thể xuất dữ liệu: {exc}")

    def _import_csv(self):
        from tkinter import filedialog
        if not self._reauthenticate():
            return
        path = filedialog.askopenfilename(filetypes=[("CSV file", "*.csv")])
        if not path:
            return
        try:
            imported = import_entries_csv(path)
            if not imported:
                messagebox.showwarning("Nhập CSV", "Không tìm thấy entry hợp lệ trong file CSV.")
                return
            if not messagebox.askyesno(
                "Nhập CSV",
                f"Thêm {len(imported)} entry vào vault hiện tại?",
                parent=self,
            ):
                return
            self.vault.setdefault("entries", []).extend(imported)
            self.sync_pending = True
            self._save_local()
            self._render_entries()
            messagebox.showinfo("Nhập CSV", f"Đã thêm {len(imported)} entry.")
        except Exception as exc:
            messagebox.showerror("Nhập CSV", f"Không thể nhập dữ liệu: {exc}")

    def _backup(self):
        from tkinter import filedialog
        path = filedialog.asksaveasfilename(defaultextension=".svbackup", filetypes=[("Secure Vault backup","*.svbackup")])
        if path:
            self._save_local()
            Path(path).write_text(json.dumps({"sync_version":self.version,"envelope":self.envelope}, ensure_ascii=False), encoding="utf-8")
            messagebox.showinfo("Backup", "Đã tạo bản sao lưu mã hóa.")

    def _restore(self):
        from tkinter import filedialog
        path = filedialog.askopenfilename(filetypes=[("Secure Vault backup","*.svbackup"),("JSON","*.json")])
        if not path:
            return
        try:
            restored = json.loads(Path(path).read_text(encoding="utf-8"))
            restored_vault = decrypt_vault(restored["envelope"], self.password)
            if messagebox.askyesno("Khôi phục", "Khôi phục sẽ thay thế dữ liệu hiện tại. Tiếp tục?"):
                self.vault = restored_vault
                self.version = int(restored.get("sync_version",0))
                self.sync_pending = True
                self._save_local()
                self._render_entries()
        except Exception:
            messagebox.showerror("Lỗi", "Backup không hợp lệ hoặc không giải mã được bằng Master Password.")

    def _sync(self):
        if not self.config_data.get("server_url") or not self.config_data.get("api_token"):
            messagebox.showwarning("Đồng bộ", "Hãy cấu hình Sync Server trong Cài đặt trước.")
            return
        self.footer.configure(text="Đang đồng bộ...")
        threading.Thread(target=self._sync_worker, daemon=True).start()

    def _sync_worker(self):
        try:
            sync = SyncClient(self.config_data)
            remote = sync.get()
            if remote is None:
                result = sync.put(self.envelope, 0)
                self.version = result["version"]
                self.sync_pending = False
                self._save_local()
                msg = "Đã tải kho mã hóa lên máy chủ lần đầu."
            elif self.sync_pending:
                remote_version = int(remote["version"])
                if remote_version != self.version:
                    self.after(0, lambda: self._resolve_conflict(remote))
                    return
                result = sync.put(self.envelope, self.version)
                self.version = result["version"]
                self.sync_pending = False
                self._save_local()
                msg = "Đã đồng bộ thay đổi lên máy chủ."
            else:
                remote_version = int(remote["version"])
                if remote_version > self.version:
                    remote_vault = decrypt_vault(remote["envelope"], self.password)
                    self.vault = remote_vault
                    self.envelope = remote["envelope"]
                    self.version = remote_version
                    self._save_local()
                    self.after(0, self._render_entries)
                    msg = "Đã tải phiên bản mới nhất từ máy chủ."
                else:
                    msg = "Dữ liệu đã đồng bộ, không có thay đổi."
            self.after(0, lambda: self.footer.configure(text=msg))
        except Exception as exc:
            message = "Xung đột phiên bản: máy chủ đã có thay đổi từ thiết bị khác." if str(exc) == "SYNC_CONFLICT" else f"Đồng bộ thất bại: {exc}"
            self.after(0, lambda: self.footer.configure(text=message))

    def _resolve_conflict(self, remote):
        choice = messagebox.askyesnocancel(
            "Xung đột đồng bộ",
            "Máy chủ đã có phiên bản khác.\n\nYes: Ghi đè máy chủ bằng dữ liệu máy này\nNo: Tải dữ liệu máy chủ về (thay thế dữ liệu hiện tại)\nCancel: Không làm gì"
        )
        if choice is None:
            self.footer.configure(text="Đã hủy xử lý xung đột.")
            return
        try:
            if choice:
                result = SyncClient(self.config_data).put(self.envelope, int(remote["version"]))
                self.version = result["version"]
                self.sync_pending = False
                self._save_local()
                self.footer.configure(text="Đã ghi đè phiên bản máy chủ.")
            else:
                self.vault = decrypt_vault(remote["envelope"], self.password)
                self.envelope = remote["envelope"]
                self.version = int(remote["version"])
                self.sync_pending = False
                self._save_local()
                self._render_entries()
                self.footer.configure(text="Đã tải dữ liệu máy chủ về.")
        except Exception as exc:
            self.footer.configure(text=f"Không xử lý được xung đột: {exc}")

    def _settings_dialog(self):
        win = ctk.CTkToplevel(self)
        win.title("Cấu hình đồng bộ")
        win.geometry("500x450")
        win.transient(self)
        win.grab_set()
        fields = {}
        for key, label, placeholder in [
            ("server_url","Sync Server URL (HTTPS)","https://your-domain.example"),
            ("vault_id","Vault ID","personal"),
            ("api_token","API Token","Token do quản trị máy chủ cấp"),
        ]:
            ctk.CTkLabel(win, text=label).pack(anchor="w", padx=22, pady=(14,2))
            field = ctk.CTkEntry(win, width=450, placeholder_text=placeholder, show="●" if key=="api_token" else "")
            field.pack(padx=22)
            enable_clipboard_editing(field)
            field.insert(0, self.config_data.get(key,""))
            fields[key] = field
        lock_on_minimize = ctk.BooleanVar(value=bool(self.config_data.get("lock_on_minimize", False)))
        ctk.CTkCheckBox(
            win,
            text="Khóa vault khi thu nhỏ ứng dụng",
            variable=lock_on_minimize,
        ).pack(anchor="w", padx=22, pady=(8, 2))
        ctk.CTkLabel(win, text="Chỉ dùng HTTPS khi đồng bộ qua Internet. Không chia sẻ API Token.", text_color="gray", wraplength=440).pack(padx=22,pady=15)
        def save():
            self.config_data = {k:v.get().strip() for k,v in fields.items()}
            self.config_data["vault_id"] = self.config_data["vault_id"] or "personal"
            self.config_data["lock_on_minimize"] = bool(lock_on_minimize.get())
            save_config(self.config_data)
            win.destroy()
            messagebox.showinfo("Cài đặt", "Đã lưu cấu hình.")
        ctk.CTkButton(win, text="Lưu cấu hình", command=save).pack(pady=10)

    def _autolock_check(self):
        current_state = self.state()
        if (
            not self.locked
            and self.config_data.get("lock_on_minimize", False)
            and current_state == "iconic"
            and self._last_window_state != "iconic"
        ):
            self._lock()
        if not self.locked and time.time() - self.last_activity > AUTOLOCK_SECONDS:
            self._lock()
        self._last_window_state = current_state
        self.after(1000, self._autolock_check)

    def _lock(self):
        self._clear_clipboard()
        if not self.locked:
            self._save_local()
        self.password = None
        self.vault = None
        self.envelope = None
        self.locked = True
        self._build_lock_screen()

if __name__ == "__main__":
    app = VaultApp()
    app.mainloop()
