"""Offline SQLite backup/restore utility.

Stop the API process before restoring a database.
"""
import argparse
import sqlite3
import shutil
from datetime import datetime, timezone
from pathlib import Path


def check_database(path: Path):
    conn = sqlite3.connect(path)
    try:
        result = conn.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        conn.close()
    if result != "ok":
        raise RuntimeError(f"SQLite integrity check failed: {result}")


def backup_database(db_path: str | Path, backup_dir: str | Path, keep: int = 14) -> Path:
    source_path = Path(db_path)
    if not source_path.exists():
        raise FileNotFoundError(source_path)
    check_database(source_path)
    destination_dir = Path(backup_dir)
    destination_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = destination_dir / f"vault_sync-{stamp}.db"
    source = sqlite3.connect(source_path)
    target = sqlite3.connect(destination)
    try:
        source.backup(target)
    finally:
        target.close()
        source.close()
    check_database(destination)
    backups = sorted(destination_dir.glob("vault_sync-*.db"), reverse=True)
    for old_backup in backups[keep:]:
        old_backup.unlink()
    return destination


def restore_database(db_path: str | Path, backup_path: str | Path):
    source = Path(backup_path)
    target = Path(db_path)
    if not source.exists():
        raise FileNotFoundError(source)
    check_database(source)
    temporary = target.with_suffix(target.suffix + ".restore.tmp")
    shutil.copy2(source, temporary)
    try:
        check_database(temporary)
        temporary.replace(target)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Secure Vault SQLite backup utility")
    subparsers = parser.add_subparsers(dest="command", required=True)
    backup_parser = subparsers.add_parser("backup")
    backup_parser.add_argument("--db", default="vault_sync.db")
    backup_parser.add_argument("--out", default="backups")
    backup_parser.add_argument("--keep", type=int, default=14)
    restore_parser = subparsers.add_parser("restore")
    restore_parser.add_argument("--db", default="vault_sync.db")
    restore_parser.add_argument("backup")
    args = parser.parse_args()
    if args.command == "backup":
        print(backup_database(args.db, args.out, args.keep))
    else:
        restore_database(args.db, args.backup)
        print(f"Restored {args.db}")


if __name__ == "__main__":
    main()
