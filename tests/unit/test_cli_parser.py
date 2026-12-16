"""Юнит-тесты разбора аргументов: ключ, IV, AAD, режимы, имя выходного файла."""
import contextlib
import io
import unittest

from src.cli_parser import parse_args, parse_aad

KEY = "000102030405060708090a0b0c0d0e0f"


def parse(*argv):
    return parse_args(["--algorithm", "aes", *argv])


class TestParseAad(unittest.TestCase):
    def test_hex_text_and_ambiguous(self):
        self.assertEqual(parse_aad("aabb"), b"\xaa\xbb")
        self.assertEqual(parse_aad(""), b"")
        self.assertEqual(parse_aad("wrongaad123"), b"wrongaad123")
        self.assertEqual(parse_aad("abc"), b"abc")          # нечётная длина - это текст
        self.assertEqual(parse_aad("database_version_3.2"), b"database_version_3.2")


class TestValidate(unittest.TestCase):
    def rejects(self, *argv):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            parse(*argv)
        self.assertEqual(cm.exception.code, 2)

    def test_ok_defaults(self):
        a = parse("--mode", "cbc", "--encrypt", "--key", KEY, "--input", "f.txt")
        self.assertEqual(a.key_bytes, bytes.fromhex(KEY))
        self.assertEqual(a.output_file, "f.txt.enc")
        self.assertEqual(a.aad_bytes, b"")

    def test_key_optional_on_encrypt_only(self):
        a = parse("--mode", "ecb", "--encrypt", "--input", "f")
        self.assertIsNone(a.key_bytes)
        self.rejects("--mode", "ecb", "--decrypt", "--input", "f")

    def test_bad_keys(self):
        for key in ("zz", "00", KEY + "00", "0" * 64):
            with self.subTest(key=key):
                self.rejects("--mode", "ecb", "--encrypt", "--key", key, "--input", "f")

    def test_weak_key_warns(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            parse("--mode", "ecb", "--encrypt", "--key", "00" * 16, "--input", "f")
        self.assertIn("WARNING", err.getvalue())

    def test_iv_rules(self):
        self.rejects("--mode", "cbc", "--encrypt", "--key", KEY, "--iv", "00" * 16, "--input", "f")
        self.rejects("--mode", "ecb", "--decrypt", "--key", KEY, "--iv", "00" * 16, "--input", "f")
        self.rejects("--mode", "cbc", "--decrypt", "--key", KEY, "--iv", "zz", "--input", "f")
        self.rejects("--mode", "cbc", "--decrypt", "--key", KEY, "--iv", "00", "--input", "f")
        a = parse("--mode", "cbc", "--decrypt", "--key", KEY, "--iv", "00" * 16, "--input", "f")
        self.assertEqual(a.iv_bytes, bytes(16))

    def test_aad_rules(self):
        self.rejects("--mode", "cbc", "--encrypt", "--key", KEY, "--aad", "aa", "--input", "f")
        self.rejects("--mode", "cbc", "--encrypt", "--key", KEY, "--aad-text", "a", "--input", "f")
        self.rejects("--mode", "gcm", "--encrypt", "--key", KEY, "--aad", "aa",
                     "--aad-text", "a", "--input", "f")
        a = parse("--mode", "gcm", "--encrypt", "--key", KEY, "--aad-text", "abcd", "--input", "f")
        self.assertEqual(a.aad_bytes, b"abcd")
        a = parse("--mode", "gcm", "--encrypt", "--key", KEY, "--aad", "abcd", "--input", "f")
        self.assertEqual(a.aad_bytes, b"\xab\xcd")

    def test_decrypt_default_output(self):
        a = parse("--mode", "ecb", "--decrypt", "--key", KEY, "--input", "f.enc")
        self.assertTrue(a.output_file.endswith(".dec"))


if __name__ == "__main__":
    unittest.main()
