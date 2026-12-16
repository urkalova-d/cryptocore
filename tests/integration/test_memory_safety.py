"""TEST-7 (спринт 8): безопасность памяти.

  * потоковое хэширование не зависит от размера файла по памяти;
  * пароль в derive затирается после использования;
  * HMAC/CMAC-файлы считаются порциями;
  * (по желанию) файл больше 1 ГБ: CRYPTOCORE_LARGE=1.

Ограничение, о котором честно сказано в SECURITY.md: шифрование и расшифрование
в CLI читают файл целиком, поэтому их потребление памяти пропорционально размеру.
"""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from unittest import mock

from src import kdf_cli
from src.hash.file_hash import hash_file
from src.hash.sha256 import SHA256
from src.mac.hmac import HMAC

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class CountingHasher:
    """Заглушка хэша: считает байты и размер самой крупной порции (сам хэш не нужен)."""

    def __init__(self):
        self.total = 0
        self.largest = 0

    def update(self, data):
        self.total += len(data)
        self.largest = max(self.largest, len(data))

    def hexdigest(self):
        return "00"


class TestStreamingMemory(unittest.TestCase):
    """hash_file читает файл порциями: размер порции и пик памяти не растут с размером файла."""

    def test_hash_file_reads_in_chunks(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = os.path.join(tmp, "big.bin")
            with open(big, "wb") as f:
                for _ in range(64):                      # 64 МБ
                    f.write(b"\xa5" * 1_000_000)
            hasher = CountingHasher()
            tracemalloc.start()
            try:
                hash_file(hasher, big)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
        self.assertEqual(hasher.total, 64_000_000)
        self.assertLessEqual(hasher.largest, 1 << 20)
        self.assertLess(peak, 1_000_000, f"пик {peak} байт для файла 64 МБ")

    def test_real_hash_matches_chunked_reading(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "f.bin")
            data = os.urandom(200_000)                   # больше нескольких порций
            with open(path, "wb") as f:
                f.write(data)
            self.assertEqual(hash_file(SHA256(), path), SHA256().hash(data))
            self.assertEqual(hash_file(HMAC(b"k" * 16, "sha256"), path),
                             HMAC(b"k" * 16, "sha256").compute(data))


class TestSensitiveDataCleanup(unittest.TestCase):
    def test_password_buffer_is_zeroed(self):
        seen = {}

        def fake_pbkdf2(password, salt, iterations, dklen):
            seen["buffer"] = password                  # тот самый bytearray
            seen["copy"] = bytes(password)
            return b"\x01" * dklen

        argv = ["--password", "super-secret", "--salt", "00" * 16, "--iterations", "1000"]
        with mock.patch.object(kdf_cli, "pbkdf2_hmac_sha256", fake_pbkdf2), \
                contextlib.redirect_stdout(io.StringIO()):
            kdf_cli.run_derive(argv)
        self.assertEqual(seen["copy"], b"super-secret")        # во время работы пароль был
        self.assertEqual(bytes(seen["buffer"]), bytes(len(seen["copy"])))   # после - нули

    def test_password_zeroed_even_on_error(self):
        holder = {}

        def boom(password, *_):
            holder["buffer"] = password
            raise RuntimeError("сбой")

        argv = ["--password", "abc123", "--salt", "00" * 16, "--iterations", "1000"]
        with mock.patch.object(kdf_cli, "pbkdf2_hmac_sha256", boom):
            with self.assertRaises(RuntimeError):
                kdf_cli.run_derive(argv)
        self.assertEqual(bytes(holder["buffer"]), bytes(6))

    def test_wipe_helper(self):
        buf = bytearray(b"secret")
        kdf_cli._wipe(buf)
        self.assertEqual(bytes(buf), bytes(6))

    def test_derived_key_not_printed_with_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "key.bin")
            r = subprocess.run(
                [sys.executable, "-m", "src.main", "derive", "--password", "pw", "--salt", "00" * 16,
                 "--iterations", "1000", "--length", "16", "--output", out],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out, "rb") as f:
                key = f.read()
            self.assertNotIn(key.hex(), r.stdout + r.stderr)

    @unittest.skipIf(os.name == "nt", "режимы доступа POSIX")
    def test_key_file_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "key.bin")
            r = subprocess.run(
                [sys.executable, "-m", "src.main", "derive", "--password", "pw", "--salt", "00" * 16,
                 "--iterations", "1000", "--length", "16", "--output", out],
                capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(os.stat(out).st_mode & 0o077, 0, "файл с ключом доступен другим")

    def test_no_secret_in_error_messages(self):
        r = subprocess.run(
            [sys.executable, "-m", "src.main", "--algorithm", "aes", "--mode", "cbc", "--decrypt",
             "--key", "00112233445566778899aabbccddeeff", "--input", "/nonexistent/file"],
            capture_output=True, text=True, cwd=ROOT)
        self.assertNotIn("00112233445566778899aabbccddeeff", r.stdout + r.stderr)


@unittest.skipUnless(os.environ.get("CRYPTOCORE_LARGE") == "1",
                     "долгий тест: задайте CRYPTOCORE_LARGE=1 (файл 1100 МиБ, около часа)")
class TestLargeFile(unittest.TestCase):
    def test_hash_over_1_gib(self):
        r = subprocess.run([sys.executable, "-m", "tests.benchmarks.benchmark_hash", "--large"],
                           capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
