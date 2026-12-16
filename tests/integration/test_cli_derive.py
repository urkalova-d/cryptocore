"""Подкоманда derive: формат вывода, соль, файл, пароль из файла/окружения (TEST-1, 7)."""
import contextlib
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import unittest

from src import kdf_cli

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SALT = "00112233445566778899aabbccddeeff"


def derive(*args, env=None):
    full_env = dict(os.environ)
    full_env.update(env or {})
    return subprocess.run([sys.executable, "-m", "src.main", "derive", *args],
                          capture_output=True, text=True, cwd=ROOT, env=full_env)


class TestDeriveCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_rfc6070_inputs_through_cli(self):
        r = derive("--password", "password", "--salt", "73616c74", "--iterations", "1", "--length", "20")
        self.assertEqual(r.returncode, 0, r.stderr)
        key, salt = r.stdout.split()
        self.assertEqual(key, hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1, 20).hex())
        self.assertEqual(salt, "73616c74")
        r = derive("--password", "password", "--salt", "73616c74", "--iterations", "2")
        self.assertEqual(r.stdout.split()[0],
                         "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")

    def test_output_format_key_space_salt(self):
        r = derive("--password", "pw", "--salt", SALT, "--iterations", "10", "--length", "16")
        self.assertRegex(r.stdout, r"^[0-9a-f]{32} " + SALT + r"\n$")

    def test_defaults(self):
        # 100000 итераций, 32 байта, соль 16 байт; итераций много, поэтому проверяем только форму
        r = derive("--password", "pw", "--iterations", "20")
        key, salt = r.stdout.split()
        self.assertEqual((len(key), len(salt)), (64, 32))

    def test_auto_salt_differs_between_runs(self):
        salts = {derive("--password", "pw", "--iterations", "1").stdout.split()[1] for _ in range(5)}
        self.assertEqual(len(salts), 5)

    def test_1000_generated_salts_are_unique(self):                 # TEST-7
        salts = set()
        for _ in range(1000):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                kdf_cli.run_derive(["--password", "pw", "--iterations", "1", "--length", "1"])
            salts.add(out.getvalue().split()[1])
        self.assertEqual(len(salts), 1000)
        self.assertTrue(all(len(s) == 32 for s in salts))

    def test_same_salt_same_key_different_password_different_key(self):
        a = derive("--password", "pw1", "--salt", SALT, "--iterations", "5").stdout
        b = derive("--password", "pw1", "--salt", SALT, "--iterations", "5").stdout
        c = derive("--password", "pw2", "--salt", SALT, "--iterations", "5").stdout
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_special_characters_and_unicode(self):
        pw = "Пароль 123! $HOME 'q' \"d\""
        r = derive("--password", pw, "--salt", SALT, "--iterations", "3", "--length", "20")
        self.assertEqual(r.stdout.split()[0],
                         hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(SALT), 3, 20).hex())

    def test_output_file_raw_bytes_without_salt(self):
        out = os.path.join(self.tmp.name, "key.bin")
        r = derive("--password", "app_key", "--salt", SALT, "--iterations", "10", "--length", "16",
                   "--output", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out, "rb") as f:
            data = f.read()
        self.assertEqual(data, hashlib.pbkdf2_hmac("sha256", b"app_key", bytes.fromhex(SALT), 10, 16))
        self.assertEqual(len(data), 16)                              # сырые байты, не hex
        self.assertNotIn(bytes.fromhex(SALT), data)                  # соли в файле нет
        self.assertNotIn(data.hex(), r.stdout)                       # ключ в консоль не печатается
        self.assertIn(SALT, r.stdout)                                # а соль показана

    def test_password_from_file(self):
        pw_file = os.path.join(self.tmp.name, "pw.txt")
        for content in (b"secret\n", b"secret\r\n", b"secret"):
            with open(pw_file, "wb") as f:
                f.write(content)
            r = derive("--password-file", pw_file, "--salt", SALT, "--iterations", "3", "--length", "16")
            self.assertEqual(r.stdout.split()[0],
                             hashlib.pbkdf2_hmac("sha256", b"secret", bytes.fromhex(SALT), 3, 16).hex())

    def test_password_from_env(self):
        r = derive("--password-env", "CRYPTOCORE_TEST_PW", "--salt", SALT, "--iterations", "3",
                   "--length", "16", env={"CRYPTOCORE_TEST_PW": "fromenv"})
        self.assertEqual(r.stdout.split()[0],
                         hashlib.pbkdf2_hmac("sha256", b"fromenv", bytes.fromhex(SALT), 3, 16).hex())

    def test_warnings_go_to_stderr(self):
        r = derive("--password", "pw", "--salt", "73616c74", "--iterations", "1")
        self.assertIn("[WARNING]", r.stderr)
        self.assertNotIn("WARNING", r.stdout)

    def test_errors(self):
        out = os.path.join(self.tmp.name, "x.bin")
        cases = [
            ["--salt", SALT],                                                    # нет пароля
            ["--password", "a", "--password-env", "HOME"],                       # два источника
            ["--password", "a", "--salt", "zz"],                                 # не hex
            ["--password", "a", "--salt", "abc"],                                # нечётная длина
            ["--password", "a", "--salt", "fixedappsalt"],                       # пример из ТЗ: не hex
            ["--password", "a", "--iterations", "0"],
            ["--password", "a", "--iterations", "abc"],
            ["--password", "a", "--length", "0"],
            ["--password", "a", "--algorithm", "scrypt"],
            ["--password-file", os.path.join(self.tmp.name, "net.txt")],         # файла нет
            ["--password-env", "CRYPTOCORE_NO_SUCH_VAR_XYZ"],                    # переменной нет
            ["--password", "a", "--iterations", "1", "--output", os.path.join(self.tmp.name, "no", "k.bin")],
        ]
        for args in cases:
            with self.subTest(args=args):
                self.assertNotEqual(derive(*args).returncode, 0)
        self.assertFalse(os.path.exists(out))

    def test_derived_key_usable_for_encryption(self):
        # ключ 16 байт подходит для AES-128: шифруем и расшифровываем
        key = derive("--password", "pw", "--salt", SALT, "--iterations", "5", "--length", "16").stdout.split()[0]
        plain = os.path.join(self.tmp.name, "p.txt")
        with open(plain, "wb") as f:
            f.write(b"hello kdf")
        enc, dec = os.path.join(self.tmp.name, "c.bin"), os.path.join(self.tmp.name, "d.txt")
        base = [sys.executable, "-m", "src.main", "--algorithm", "aes", "--mode", "gcm", "--key", key]
        self.assertEqual(subprocess.run(base + ["--encrypt", "--input", plain, "--output", enc],
                                        capture_output=True, cwd=ROOT).returncode, 0)
        self.assertEqual(subprocess.run(base + ["--decrypt", "--input", enc, "--output", dec],
                                        capture_output=True, cwd=ROOT).returncode, 0)
        with open(dec, "rb") as f:
            self.assertEqual(f.read(), b"hello kdf")

    def test_wipe(self):
        buf = bytearray(b"secret")
        kdf_cli._wipe(buf)
        self.assertEqual(bytes(buf), b"\x00" * 6)

    def test_other_commands_unaffected(self):
        p = os.path.join(self.tmp.name, "h.txt")
        with open(p, "wb") as f:
            f.write(b"abc")
        r = subprocess.run([sys.executable, "-m", "src.main", "dgst", "--algorithm", "sha256", "--input", p],
                           capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(r.stdout.split()[0], hashlib.sha256(b"abc").hexdigest())


if __name__ == "__main__":
    unittest.main()
