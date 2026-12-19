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
