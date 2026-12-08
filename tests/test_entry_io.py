import unittest
from pathlib import Path

from client.entry_io import export_entries_csv, import_entries_csv


class EntryIoTests(unittest.TestCase):
    def test_csv_round_trip(self):
        entries = [{
            "title": "Example",
            "username": "alice",
            "password": "secret",
            "url": "https://example.test",
            "notes": "note",
            "classification": "Cá nhân",
            "category": "Website",
            "totp_secret": "",
        }]
        path = Path(__file__).parent / "_entries_test.csv"
        try:
            export_entries_csv(entries, path)
            imported = import_entries_csv(path)
        finally:
            path.unlink(missing_ok=True)
        self.assertEqual(imported[0]["title"], "Example")
        self.assertEqual(imported[0]["password"], "secret")
        self.assertEqual(imported[0]["classification"], "Cá nhân")


if __name__ == "__main__":
    unittest.main()
