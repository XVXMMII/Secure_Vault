"""Plain CSV import/export for vault entries."""
import csv
import secrets
from pathlib import Path


CSV_FIELDS = (
    "title",
    "username",
    "password",
    "url",
    "notes",
    "classification",
    "category",
    "totp_secret",
)


def export_entries_csv(entries: list[dict], path: str | Path):
    target = Path(path)
    with target.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        for entry in entries:
            writer.writerow({field: entry.get(field, "") for field in CSV_FIELDS})


def import_entries_csv(path: str | Path) -> list[dict]:
    source = Path(path)
    with source.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"title", "username", "password"}.issubset(reader.fieldnames):
            raise ValueError("CSV must contain title, username and password columns")
        entries = []
        for row in reader:
            title = (row.get("title") or "").strip()
            password = row.get("password") or ""
            if not title or not password:
                continue
            entries.append({
                "id": secrets.token_hex(8),
                "title": title,
                "username": (row.get("username") or "").strip(),
                "password": password,
                "url": (row.get("url") or "").strip(),
                "notes": row.get("notes") or "",
                "classification": row.get("classification") or "Cá nhân",
                "category": row.get("category") or "Website",
                "totp_secret": row.get("totp_secret") or "",
            })
        return entries
