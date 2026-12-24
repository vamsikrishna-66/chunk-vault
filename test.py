import os
from pathlib import Path
import random
import sqlite3
import subprocess
import tempfile
import unittest


class Storage(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root / "source"
        self.source.write_bytes(random.Random(7).randbytes(512000))
        self.db = self.root / "db"

    def call(self, *args, code=0, crash=False):
        binary = "./vault"
        env = os.environ.copy()
        if crash:
            binary = self.root / "fault"
            subprocess.run(["g++", "-std=c++17", "-DFAULT_TEST", "vault.cpp",
                            "-lsqlite3", "-lcrypto", "-o", binary], check=True)
            env["CRASH_BEFORE_COMMIT"] = "1"
        result = subprocess.run([binary, self.db, *args], capture_output=True, env=env)
        self.assertEqual(result.returncode, code, result.stderr)
        return result.stdout.decode().strip()

    def test_swapped_parts(self):
        self.call("put", "a", self.source)
        with sqlite3.connect(self.db) as db:
            for old, new in [(0, -1), (1, 0), (-1, 1)]:
                db.execute("UPDATE parts SET seq=? WHERE seq=?", (new, old))
        self.call("verify", code=1)
        self.call("get", "a", self.root / "out", code=1)
        self.assertFalse(list(self.root.glob("out*")))

    def test_read_only_audit(self):
        self.call("verify", code=1)
        self.assertFalse(self.db.exists())
        for name in ["one", "two"]:
            self.call("put", name, self.source)
        self.source.write_bytes(b"")
        self.call("put", "empty", self.source)
        before = self.db.read_bytes()
        self.assertEqual(self.call("verify"), "verified 3 backups, 0 without whole-file digests")
        self.assertEqual(before, self.db.read_bytes())
        self.call("drop", "one")
        self.call("verify")

    def test_bad_reference_counts(self):
        self.call("put", "a", self.source)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE chunks SET refs=refs+1")
        self.call("verify", code=1)

    def test_truncated_digest(self):
        self.call("put", "a", self.source)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE files SET digest=x'00'")
        self.call("verify", code=1)
        self.call("get", "a", self.root / "out", code=1)
        self.assertFalse((self.root / "out").exists())

    def test_missing_chunk(self):
        self.call("put", "a", self.source)
        with sqlite3.connect(self.db) as db:
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("DELETE FROM chunks WHERE id=(SELECT id FROM parts WHERE seq=0)")
        self.call("verify", code=1)
        self.call("get", "a", self.root / "out", code=1)

    def test_legacy_upgrade(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE files(name BLOB PRIMARY KEY,size INTEGER,count INTEGER)")
            db.execute("INSERT INTO files VALUES(?,0,0)", (b"legacy",))
        self.call("stats")
        self.assertIn("1 without", self.call("verify"))
        self.call("put", "new", self.source)
        self.assertIn("2 backups, 1 without", self.call("verify"))
        self.call("get", "legacy", self.root / "old")
        self.assertEqual((self.root / "old").read_bytes(), b"")
        self.call("get", "new", self.root / "new")
        self.assertEqual((self.root / "new").read_bytes(), self.source.read_bytes())

    def test_shared(self):
        self.call("put", "a", self.source)
        self.call("put", "b", self.source)
        self.assertIn("stored 512000 logical 1024000", self.call("stats"))
        self.call("drop", "a")
        self.call("compact")
        self.call("get", "b", self.root / "out")
        self.assertEqual((self.root / "out").read_bytes(), self.source.read_bytes())
        self.call("drop", "b")
        self.assertIn("chunks 0 references 0", self.call("stats"))

    def test_shift(self):
        self.call("put", "a", self.source)
        self.source.write_bytes(b"insert" + self.source.read_bytes())
        self.call("put", "b", self.source)
        stats = self.call("stats")
        print(stats)
        self.assertLess(int(stats.split()[5]), 600000)

    def test_interruption(self):
        self.call("put", "a", self.source)
        before = self.call("stats")
        self.call("put", "b", self.source, code=77, crash=True)
        self.assertEqual(before, self.call("stats"))
        self.call("get", "b", self.root / "out", code=1)
        self.call("drop", "a", code=77, crash=True)
        self.call("get", "a", self.root / "out")
        self.assertEqual((self.root / "out").read_bytes(), self.source.read_bytes())

    def test_corruption(self):
        self.call("put", "a", self.source)
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE chunks SET data=x'01'")
        self.call("get", "a", self.root / "out", code=1)
        self.assertFalse((self.root / "out").exists())

    def test_empty(self):
        self.source.write_bytes(b"")
        self.call("put", "zero", self.source)
        self.call("get", "zero", self.root / "out")
        self.assertEqual((self.root / "out").read_bytes(), b"")

    def test_no_overwrite(self):
        self.call("put", "a", self.source)
        self.call("put", "a", self.source, code=1)
        self.call("get", "a", self.source, code=1)


unittest.main()
