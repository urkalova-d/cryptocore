"""GCM и Encrypt-then-MAC через командную строку: --mode gcm/etm, --aad, --nonce."""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "00112233445566778899aabbccddeeff"
ZERO_KEY = "00" * 16


def run(*args):
    return subprocess.run([sys.executable, "-m", "src.main", "--algorithm", "aes", *args],
                          capture_output=True, text=True, cwd=ROOT)


class TestAeadCli(unittest.TestCase):
    mode = "gcm"
    nonce_len = 12
    tag_len = 16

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

    def encrypt(self, plain, out, aad=None, key=KEY):
        extra = ["--aad", aad] if aad is not None else []
        return run("--mode", self.mode, "--encrypt", "--key", key, "--input", plain,
                   "--output", out, *extra)

    def decrypt(self, src, out, aad=None, key=KEY, *more):
        extra = ["--aad", aad] if aad is not None else []
        return run("--mode", self.mode, "--decrypt", "--key", key, "--input", src,
                   "--output", out, *extra, *more)

    def test_roundtrip_with_aad(self):
        plain = self.path("p.txt", b"Hello GCM world")
        enc, dec = self.path("c.bin"), self.path("d.txt")
        self.assertEqual(self.encrypt(plain, enc, "aabbccddeeff").returncode, 0)
        r = self.decrypt(enc, dec, "aabbccddeeff")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("[SUCCESS] Decryption completed successfully", r.stdout)
        self.assertEqual(self.read(dec), b"Hello GCM world")

    def test_output_format_nonce_ciphertext_tag(self):
        data = os.urandom(100)
        enc = self.path("c.bin")
        self.encrypt(self.path("p", data), enc)
        self.assertEqual(len(self.read(enc)), self.nonce_len + 100 + self.tag_len)

    def test_empty_aad_forms_are_equal(self):
        plain, enc, dec = self.path("p", b"data"), self.path("c"), self.path("d")
        self.encrypt(plain, enc)                        # без --aad
        for aad in (None, ""):
            self.assertEqual(self.decrypt(enc, dec, aad).returncode, 0)

    def test_wrong_aad_fails_without_output(self):
        plain, enc, dec = self.path("p", b"secret"), self.path("c"), self.path("d.txt")
        self.encrypt(plain, enc, "aabbccddeeff")
        r = self.decrypt(enc, dec, "aabbccddee00")
        self.assertEqual(r.returncode, 1)
        self.assertIn("[ERROR] Authentication failed", r.stderr)
        self.assertNotIn("secret", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(dec))           # файл не создан (IO-3)

    def test_missing_aad_on_decrypt_fails(self):
        plain, enc, dec = self.path("p", b"secret"), self.path("c"), self.path("d.txt")
        self.encrypt(plain, enc, "aabb")
        self.assertEqual(self.decrypt(enc, dec).returncode, 1)
        self.assertFalse(os.path.exists(dec))

    def test_tampered_ciphertext_and_tag(self):
        plain, enc = self.path("p", b"0123456789" * 5), self.path("c")
        self.encrypt(plain, enc, "01")
        original = self.read(enc)
        # позиции: nonce, середина шифротекста, последний байт тега
        for pos in (0, self.nonce_len + 3, len(original) - 1):
            tampered = bytearray(original)
            tampered[pos] ^= 0x01
            dec = self.path(f"d{pos}.txt")
            r = self.decrypt(self.path("t.bin", bytes(tampered)), dec, "01")
            self.assertEqual(r.returncode, 1, f"pos {pos}")
            self.assertIn("Authentication failed", r.stderr)
            self.assertFalse(os.path.exists(dec))

    def test_wrong_key_fails(self):
        plain, enc, dec = self.path("p", b"x"), self.path("c"), self.path("d")
        self.encrypt(plain, enc)
        r = self.decrypt(enc, dec, None, "ff" + KEY[2:])
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(dec))

    def test_nonce_is_random_each_time(self):
        plain = self.path("p", b"same")
        nonces = set()
        for i in range(5):
            enc = self.path(f"c{i}")
            self.encrypt(plain, enc)
            nonces.add(self.read(enc)[:self.nonce_len])
        self.assertEqual(len(nonces), 5)

    def test_too_short_input(self):
        r = self.decrypt(self.path("s", b"\x01" * 5), self.path("d"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("too short", r.stderr)

    def test_explicit_nonce_decrypt_without_embedded_nonce(self):
        plain, enc, dec = self.path("p", b"payload"), self.path("c"), self.path("d")
        self.encrypt(plain, enc, "aa")
        raw = self.read(enc)
        body = self.path("body", raw[self.nonce_len:])
        r = self.decrypt(body, dec, "aa", KEY, "--nonce", raw[:self.nonce_len].hex())
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(dec), b"payload")
        # --iv - прежнее имя того же аргумента
        r = self.decrypt(body, self.path("d2"), "aa", KEY, "--iv", raw[:self.nonce_len].hex())
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_argument_errors(self):
        plain = self.path("p", b"x")
        bad = [
            ["--aad", "zz"],                         # не hex
            ["--aad", "abc"],                        # нечётная длина
            ["--iv", "00"],                          # не та длина nonce
        ]
        for extra in bad:
            with self.subTest(extra=extra):
                r = run("--mode", self.mode, "--encrypt", "--key", KEY, "--input", plain,
                        "--output", self.path("o"), *extra)
                self.assertNotEqual(r.returncode, 0)


class TestGcmCli(TestAeadCli):
    def test_nist_vector_through_cli(self):
        # тестовый случай 2: ключ и nonce из нулей, открытый текст - 16 нулевых байт
        plain, out = self.path("p", b"\x00" * 16), self.path("o")
        r = run("--mode", "gcm", "--encrypt", "--key", ZERO_KEY, "--iv", "00" * 12,
                "--aad", "", "--input", plain, "--output", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(out).hex(),
                         "00" * 12 + "0388dace60b6a392f328c2b971b2fe78"
                         + "ab6e47d42cec13bdf53a67b21257bddf")
        self.assertIn("[WARNING]", r.stderr)            # предупреждение о явном nonce

    def test_nist_vector_with_aad_through_cli(self):
        # тестовый случай 4 (AAD 20 байт, сообщение 60 байт)
        from tests.test_gcm import NIST_VECTORS
        k, n, p, a, c, t = NIST_VECTORS[3]
        plain, out = self.path("p", bytes.fromhex(p)), self.path("o")
        r = run("--mode", "gcm", "--encrypt", "--key", k, "--nonce", n, "--aad", a,
                "--input", plain, "--output", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.read(out).hex(), n + c + t)

    def test_explicit_nonce_not_allowed_for_other_modes(self):
        r = run("--mode", "cbc", "--encrypt", "--key", KEY, "--iv", "00" * 16,
                "--input", self.path("p", b"x"), "--output", self.path("o"))
        self.assertNotEqual(r.returncode, 0)

    def test_aad_not_allowed_for_other_modes(self):
        r = run("--mode", "ctr", "--encrypt", "--key", KEY, "--aad", "aa",
                "--input", self.path("p", b"x"), "--output", self.path("o"))
        self.assertNotEqual(r.returncode, 0)

    def test_random_key_generated_when_omitted(self):
        r = run("--mode", "gcm", "--encrypt", "--input", self.path("p", b"x"),
                "--output", self.path("o"))
        self.assertEqual(r.returncode, 0)
        self.assertIn("[INFO] Generated random key:", r.stdout)


class TestEtmCli(TestAeadCli):
    mode = "etm"
    nonce_len = 16
    tag_len = 32


if __name__ == "__main__":
    unittest.main()
