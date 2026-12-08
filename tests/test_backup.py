import shutil
import sqlite3
import unittest
from pathlib import Path

from server.backup import backup_database, restore_database


class BackupTests(unittest.TestCase):
    def test_backup_and_restore(self):
        root = Path(__file__).parent
        source = root / "_backup_source.db"
        restored = root / "_backup_restored.db"
        backup_dir = root / "_backup_files"
        try:
            conn = sqlite3.connect(source)
            try:
                conn.execute("CREATE TABLE sample(value TEXT)")
                conn.execute("INSERT INTO sample(value) VALUES('ok')")
                conn.commit()
            finally:
                conn.close()
            backup = backup_database(source, backup_dir, keep=3)
            restore_database(restored, backup)
            conn = sqlite3.connect(restored)
            try:
                value = conn.execute("SELECT value FROM sample").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(value, "ok")
        finally:
            source.unlink(missing_ok=True)
            restored.unlink(missing_ok=True)
            shutil.rmtree(backup_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
