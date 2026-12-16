"""TEST-4 (спринт 8): негативные сценарии через командную строку.

Проверяется, что при любой ошибке программа завершается ненулевым кодом, пишет
понятное сообщение и не оставляет выходной файл с частичным результатом.
"""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = "00112233445566778899aabbccddeeff"
OTHER_KEY = "ffeeddccbbaa99887766554433221100"


def cc(*args):
    return subprocess.run([sys.executable, "-m", "src.main", *args],
                          capture_output=True, text=True, cwd=ROOT)


def is_root_or_windows():
    return os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.plain = self.path("plain.txt", b"secret message for tests\n")

    def path(self, name, data=None):
        p = os.path.join(self.tmp.name, name)
        if data is not None:
            with open(p, "wb") as f:
                f.write(data)
        return p

    def enc(self, mode, out, *extra, key=KEY):
        r = cc("--algorithm", "aes", "--mode", mode, "--encrypt", "--key", key,
               "--input", self.plain, "--output", out, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)

    def dec(self, mode, src, out, *extra, key=KEY):
        return cc("--algorithm", "aes", "--mode", mode, "--decrypt", "--key", key,
                  "--input", src, "--output", out, *extra)

    def read(self, p):
        with open(p, "rb") as f:
            return f.read()

    def flip(self, src, dst, index):
        data = bytearray(self.read(src))
        data[index] ^= 0x01
        return self.path(dst, bytes(data))


class TestBadArguments(Base):
    def test_bad_key_lengths_and_format(self):
        for key in ("00" * 15, "00" * 17, "00" * 24, "00" * 32, "", "xyz", "0g" * 16):
            with self.subTest(key=key):
                r = cc("--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", key,
                       "--input", self.plain, "--output", self.path("o"))
                self.assertNotEqual(r.returncode, 0)
                self.assertFalse(os.path.exists(self.path("o")))

    def test_malformed_iv(self):
        enc = self.path("c.bin")
        self.enc("cbc", enc)
        for iv in ("00" * 15, "00" * 17, "zz" * 16, "abc"):
            with self.subTest(iv=iv):
                r = self.dec("cbc", enc, self.path("o"), "--iv", iv)
                self.assertNotEqual(r.returncode, 0)

    def test_unknown_mode_and_algorithm(self):
        r = cc("--algorithm", "aes", "--mode", "xts", "--encrypt", "--key", KEY, "--input", self.plain)
        self.assertNotEqual(r.returncode, 0)
        r = cc("--algorithm", "des", "--mode", "cbc", "--encrypt", "--key", KEY, "--input", self.plain)
        self.assertNotEqual(r.returncode, 0)

    def test_decrypt_without_key(self):
        r = cc("--algorithm", "aes", "--mode", "cbc", "--decrypt", "--input", self.plain)
        self.assertNotEqual(r.returncode, 0)

    def test_hash_unknown_algorithm(self):
        self.assertNotEqual(cc("dgst", "--algorithm", "md5", "--input", self.plain).returncode, 0)


class TestFilesystem(Base):
    def test_missing_input(self):
        r = self.dec("cbc", self.path("nope.bin"), self.path("o"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("does not exist", r.stderr)

    def test_input_is_directory(self):
        r = self.dec("cbc", self.tmp.name, self.path("o"))
        self.assertEqual(r.returncode, 1)

    def test_output_directory_missing(self):
        r = cc("--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", KEY,
               "--input", self.plain, "--output", os.path.join(self.tmp.name, "no", "dir", "o"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("could not write", r.stderr)

    def test_hash_missing_file(self):
        r = cc("dgst", "--algorithm", "sha256", "--input", self.path("nope"))
        self.assertEqual(r.returncode, 1)

    @unittest.skipIf(is_root_or_windows(), "права доступа не действуют для root / на Windows")
    def test_permission_denied(self):
        locked = self.path("locked.txt", b"x")
        os.chmod(locked, 0)
        self.addCleanup(os.chmod, locked, 0o600)
        r = cc("--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", KEY,
               "--input", locked, "--output", self.path("o"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("not readable", r.stderr)


class TestTampering(Base):
    def check_rejected(self, mode, tampered, *extra):
        out = self.path("out_" + mode)
        r = self.dec(mode, tampered, out, *extra)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("Authentication failed", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(out), "при отказе выходной файл не создаётся")

    def test_gcm_tampered_nonce_ciphertext_tag(self):
        enc = self.path("g.bin")
        self.enc("gcm", enc, "--aad", "aabb")
        size = len(self.read(enc))
        for index in (0, 12, size - 1):          # nonce, шифротекст, тег
            with self.subTest(index=index):
                self.check_rejected("gcm", self.flip(enc, "t.bin", index), "--aad", "aabb")

    def test_gcm_wrong_aad_and_key(self):
        enc = self.path("g.bin")
        self.enc("gcm", enc, "--aad", "aabb")
        self.check_rejected("gcm", enc, "--aad", "aabc")
        self.check_rejected("gcm", enc)                       # AAD пропущена
        out = self.path("o2")
        r = self.dec("gcm", enc, out, "--aad", "aabb", key=OTHER_KEY)
        self.assertEqual(r.returncode, 1)

    def test_gcm_truncated(self):
        enc = self.path("g.bin")
        self.enc("gcm", enc)
        short = self.path("short.bin", self.read(enc)[:20])
        self.assertEqual(self.dec("gcm", short, self.path("o3")).returncode, 1)

    def test_etm_tampered_and_wrong_aad(self):
        enc = self.path("e.bin")
        self.enc("etm", enc, "--aad-text", "ctx")
        for index in (0, 20, len(self.read(enc)) - 1):
            with self.subTest(index=index):
                self.check_rejected("etm", self.flip(enc, "t.bin", index), "--aad-text", "ctx")
        self.check_rejected("etm", enc, "--aad-text", "other")

    def test_cbc_truncated_or_bad_padding(self):
        enc = self.path("c.bin")
        self.enc("cbc", enc)
        r = self.dec("cbc", self.path("t.bin", self.read(enc)[:-3]), self.path("o"))
        self.assertNotEqual(r.returncode, 0)

    def test_hmac_wrong_key_and_tampered_file(self):
        f = self.path("m.txt", b"payload")
        mac = self.path("m.mac")
        self.assertEqual(cc("dgst", "--algorithm", "sha256", "--hmac", "--key", KEY,
                            "--input", f, "--output", mac).returncode, 0)
        ok = cc("dgst", "--algorithm", "sha256", "--hmac", "--key", KEY, "--input", f, "--verify", mac)
        self.assertEqual(ok.returncode, 0)
        bad = cc("dgst", "--algorithm", "sha256", "--hmac", "--key", OTHER_KEY, "--input", f, "--verify", mac)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("verification failed", bad.stdout + bad.stderr)
        f2 = self.path("m2.txt", b"payloae")
        bad = cc("dgst", "--algorithm", "sha256", "--hmac", "--key", KEY, "--input", f2, "--verify", mac)
        self.assertEqual(bad.returncode, 1)

    def test_hmac_malformed_mac_file(self):
        f = self.path("m.txt", b"payload")
        bad_mac = self.path("bad.mac", b"not-a-mac")
        r = cc("dgst", "--algorithm", "sha256", "--hmac", "--key", KEY, "--input", f, "--verify", bad_mac)
        self.assertNotEqual(r.returncode, 0)


class TestDeriveNegative(Base):
    def test_derive_bad_arguments(self):
        bad = [
            ["--password", "p", "--salt", "zz", "--iterations", "10"],        # соль не hex
            ["--password", "p", "--salt", "00", "--iterations", "0"],         # 0 итераций
            ["--password", "p", "--salt", "00", "--iterations", "10", "--length", "0"],
            ["--salt", "00", "--iterations", "10"],                           # нет пароля
        ]
        for args in bad:
            with self.subTest(args=args):
                self.assertNotEqual(cc("derive", *args).returncode, 0)


if __name__ == "__main__":
    unittest.main()
