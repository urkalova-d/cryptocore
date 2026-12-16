"""TEST-6 (спринт 8): совместимость с OpenSSL и системными утилитами.

Все режимы AES-128 проверяются в обе стороны через `openssl enc`. GCM утилита
enc не поддерживает, поэтому он сверяется с эталонной библиотекой
(tests/tools/gcm_reference.py). Хэши, HMAC, CMAC и PBKDF2 сверяются с
`openssl dgst`, `openssl mac`, `openssl kdf` и sha256sum. Если утилиты нет в
системе, соответствующие тесты пропускаются.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.tools.gcm_reference import reference_encrypt

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEY = "2b7e151628aed2a6abf7158809cf4f3c"
IV = "000102030405060708090a0b0c0d0e0f"
OPENSSL = shutil.which("openssl")
DATA = bytes((i * 7 + 3) % 256 for i in range(1000))


def cc(*args):
    return subprocess.run([sys.executable, "-m", "src.main", *args],
                          capture_output=True, text=True, cwd=ROOT)


def openssl(*args, data=None):
    return subprocess.run([OPENSSL, *args], input=data, capture_output=True)


@unittest.skipUnless(OPENSSL, "openssl не найден в PATH")
class TestSymmetricModes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def path(self, name, data=None):
        p = os.path.join(self.tmp.name, name)
        if data is not None:
            with open(p, "wb") as f:
                f.write(data)
        return p

    def read(self, p):
        with open(p, "rb") as f:
            return f.read()

    def test_ecb_both_directions(self):
        plain, enc = self.path("p", DATA), self.path("c")
        self.assertEqual(cc("--algorithm", "aes", "--mode", "ecb", "--encrypt", "--key", KEY,
                            "--input", plain, "--output", enc).returncode, 0)
        ref = openssl("enc", "-aes-128-ecb", "-K", KEY, data=DATA).stdout
        self.assertEqual(self.read(enc), ref)
        # OpenSSL -> наша расшифровка
        out = self.path("d")
        self.assertEqual(cc("--algorithm", "aes", "--mode", "ecb", "--decrypt", "--key", KEY,
                            "--input", self.path("ref", ref), "--output", out).returncode, 0)
        self.assertEqual(self.read(out), DATA)

    def _iv_mode(self, mode):
        plain, enc = self.path("p", DATA), self.path("c")
        # наше шифрование -> расшифровка OpenSSL (IV лежит в первых 16 байтах файла)
        self.assertEqual(cc("--algorithm", "aes", "--mode", mode, "--encrypt", "--key", KEY,
                            "--input", plain, "--output", enc).returncode, 0)
        blob = self.read(enc)
        iv, body = blob[:16], blob[16:]
        back = openssl("enc", f"-aes-128-{mode}", "-d", "-K", KEY, "-iv", iv.hex(), data=body)
        self.assertEqual(back.returncode, 0, back.stderr)
        self.assertEqual(back.stdout, DATA)
        # шифрование OpenSSL -> наша расшифровка с --iv
        ref = openssl("enc", f"-aes-128-{mode}", "-K", KEY, "-iv", IV, data=DATA).stdout
        out = self.path("d")
        r = cc("--algorithm", "aes", "--mode", mode, "--decrypt", "--key", KEY, "--iv", IV,
               "--input", self.path("ref", ref), "--output", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(out), DATA)

    def test_cbc(self):
        self._iv_mode("cbc")

    def test_cfb(self):
        self._iv_mode("cfb")

    def test_ofb(self):
        self._iv_mode("ofb")

    def test_ctr(self):
        self._iv_mode("ctr")

    def test_empty_file_cbc(self):
        ref = openssl("enc", "-aes-128-cbc", "-K", KEY, "-iv", IV, data=b"").stdout
        out = self.path("d")
        r = cc("--algorithm", "aes", "--mode", "cbc", "--decrypt", "--key", KEY, "--iv", IV,
               "--input", self.path("ref", ref), "--output", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(out), b"")


class TestGcmReference(unittest.TestCase):
    def test_against_reference_library(self):
        key, nonce, aad = bytes.fromhex(KEY), bytes.fromhex("cafebabefacedbaddecaf888"), b"hdr"
        ref = reference_encrypt(key, nonce, DATA, aad)
        if ref is None:
            self.skipTest("нет эталонной библиотеки GCM")
        with tempfile.TemporaryDirectory() as tmp:
            plain, enc = os.path.join(tmp, "p"), os.path.join(tmp, "c")
            with open(plain, "wb") as f:
                f.write(DATA)
            r = cc("--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", KEY,
                   "--nonce", nonce.hex(), "--aad-text", "hdr", "--input", plain, "--output", enc)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(enc, "rb") as f:
                self.assertEqual(f.read(), nonce + ref)


@unittest.skipUnless(OPENSSL, "openssl не найден в PATH")
class TestHashMacKdf(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.file = os.path.join(self.tmp.name, "f.bin")
        with open(self.file, "wb") as f:
            f.write(DATA)

    def test_sha256_and_sha3(self):
        for ours, theirs in (("sha256", "-sha256"), ("sha3-256", "-sha3-256")):
            with self.subTest(algorithm=ours):
                value = cc("dgst", "--algorithm", ours, "--input", self.file).stdout.split()[0]
                ref = openssl("dgst", theirs, self.file).stdout.decode().split("= ")[1].strip()
                self.assertEqual(value, ref)

    @unittest.skipUnless(shutil.which("sha256sum"), "sha256sum не найден")
    def test_sha256sum(self):
        ref = subprocess.run(["sha256sum", self.file], capture_output=True, text=True).stdout.split()[0]
        self.assertEqual(cc("dgst", "--algorithm", "sha256", "--input", self.file).stdout.split()[0], ref)

    def test_hmac(self):
        value = cc("dgst", "--algorithm", "sha256", "--hmac", "--key", KEY,
                   "--input", self.file).stdout.split()[0]
        ref = openssl("dgst", "-sha256", "-mac", "HMAC", "-macopt", f"hexkey:{KEY}", self.file)
        self.assertEqual(value, ref.stdout.decode().split("= ")[1].strip())

    def test_cmac(self):
        value = cc("dgst", "--cmac", "--key", KEY, "--input", self.file).stdout.split()[0]
        ref = openssl("mac", "-cipher", "AES-128-CBC", "-macopt", f"hexkey:{KEY}",
                      "-in", self.file, "CMAC")
        if ref.returncode != 0:
            self.skipTest("эта версия openssl не поддерживает 'openssl mac'")
        self.assertEqual(value.lower(), ref.stdout.decode().strip().lower())

    def test_pbkdf2(self):
        r = cc("derive", "--password", "password", "--salt", "73616c74",
               "--iterations", "1000", "--length", "32")
        key = r.stdout.split()[0]
        ref = openssl("kdf", "-keylen", "32", "-kdfopt", "digest:SHA256", "-kdfopt", "pass:password",
                      "-kdfopt", "hexsalt:73616c74", "-kdfopt", "iter:1000", "PBKDF2")
        if ref.returncode != 0:
            self.skipTest("эта версия openssl не поддерживает 'openssl kdf'")
        self.assertEqual(key, ref.stdout.decode().strip().replace(":", "").lower())


if __name__ == "__main__":
    unittest.main()
