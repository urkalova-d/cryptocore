"""Юнит-тесты file_io и hash_file: ошибки файловой системы."""
import contextlib
import io
import os
import tempfile
import unittest

from src.file_io import read_input_file, write_output_file
from src.hash.file_hash import hash_file
from src.hash.sha256 import SHA256


class TestFileIo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name):
        return os.path.join(self.tmp.name, name)

    def fails(self, func, *args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            func(*args)
        self.assertEqual(cm.exception.code, 1)
        return err.getvalue()

    def test_write_then_read(self):
        write_output_file(self.path("a"), b"\x00\xffdata")
        self.assertEqual(read_input_file(self.path("a")), b"\x00\xffdata")

    def test_read_missing(self):
        self.assertIn("does not exist", self.fails(read_input_file, self.path("nope")))

    def test_read_directory(self):
        self.assertIn("Error", self.fails(read_input_file, self.tmp.name))

    def test_write_to_missing_directory(self):
        self.assertIn("could not write", self.fails(write_output_file, self.path("no/dir/f"), b"x"))

    def test_hash_file_ok_and_errors(self):
        write_output_file(self.path("h"), b"abc")
        self.assertEqual(hash_file(SHA256(), self.path("h")), SHA256().hash(b"abc"))
        self.assertIn("does not exist", self.fails(hash_file, SHA256(), self.path("nope")))
        self.assertIn("directory", self.fails(hash_file, SHA256(), self.tmp.name))


if __name__ == "__main__":
    unittest.main()
