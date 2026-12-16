"""PBKDF2-HMAC-SHA256: известные ответы (TEST-1), повторяемость (TEST-2),
длины 1-100 (TEST-3), сверка с hashlib и OpenSSL (TEST-4).

Важно про векторы RFC 6070: они опубликованы для PBKDF2-HMAC-SHA1. Значения из
ТЗ (0c60c80f..., ea6c014d..., 4b007901...) - это ответы для SHA-1, у SHA-256 они
другие. Входы (пароль, соль, число итераций) здесь те же, что в RFC 6070, а
ожидаемые значения - для SHA-256 (сверены с hashlib и OpenSSL).
"""
import hashlib
import os
import shutil
import subprocess
import unittest

from src.kdf.pbkdf2 import pbkdf2_hmac_sha256

# входы RFC 6070 -> ответы для HMAC-SHA256
RFC6070_INPUTS_SHA256 = [
    (b"password", b"salt", 1, 32,
     "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"),
    (b"password", b"salt", 2, 32,
     "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"),
    (b"password", b"salt", 4096, 32,
     "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"),
    (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 40,
     "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"),
    # вход с нулевыми байтами из RFC 6070: "pass\0word", "sa\0lt"
    (b"pass\x00word", b"sa\x00lt", 4096, 16, None),
]

# ответы из самого RFC 6070 (SHA-1) - для пояснения, что к SHA-256 они не относятся
RFC6070_SHA1_ANSWERS = {
    1: "0c60c80f961f0e71f3a9b524af6012062fe037a6",
    2: "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
}


class TestKnownAnswers(unittest.TestCase):
    def test_rfc6070_inputs_sha256(self):
        for i, (pw, salt, it, dklen, expected) in enumerate(RFC6070_INPUTS_SHA256, 1):
            with self.subTest(case=i):
                result = pbkdf2_hmac_sha256(pw, salt, it, dklen)
                if expected is not None:
                    self.assertEqual(result.hex(), expected)
                self.assertEqual(result, hashlib.pbkdf2_hmac("sha256", pw, salt, it, dklen))

    def test_sha1_answers_are_not_sha256_answers(self):
        # ожидаемые значения из ТЗ принадлежат SHA-1: у SHA-256 первые 20 байт другие
        for iterations, sha1_hex in RFC6070_SHA1_ANSWERS.items():
            ours = pbkdf2_hmac_sha256(b"password", b"salt", iterations, 20).hex()
            self.assertNotEqual(ours, sha1_hex)
            self.assertEqual(sha1_hex,
                             hashlib.pbkdf2_hmac("sha1", b"password", b"salt", iterations, 20).hex())


class TestProperties(unittest.TestCase):
    def test_deterministic(self):                                   # TEST-2
        results = {pbkdf2_hmac_sha256(b"pw", b"salt", 50, 32) for _ in range(5)}
        self.assertEqual(len(results), 1)

    def test_all_lengths_1_to_100(self):                            # TEST-3
        for dklen in range(1, 101):
            with self.subTest(dklen=dklen):
                result = pbkdf2_hmac_sha256(b"password", b"salt", 3, dklen)
                self.assertEqual(len(result), dklen)                # ровно столько, сколько просили
                self.assertEqual(result,
                                 hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 3, dklen))

    def test_shorter_key_is_prefix_of_longer(self):
        long_key = pbkdf2_hmac_sha256(b"pw", b"salt", 4, 100)
        self.assertEqual(pbkdf2_hmac_sha256(b"pw", b"salt", 4, 37), long_key[:37])

    def test_arbitrary_password_and_salt_lengths(self):             # KDF-3
        for p_len in (0, 1, 63, 64, 65, 200):
            for s_len in (0, 1, 8, 16, 100):
                pw, salt = os.urandom(p_len), os.urandom(s_len)
                with self.subTest(p=p_len, s=s_len):
                    self.assertEqual(pbkdf2_hmac_sha256(pw, salt, 2, 40),
                                     hashlib.pbkdf2_hmac("sha256", pw, salt, 2, 40))

    def test_different_inputs_give_different_keys(self):
        base = pbkdf2_hmac_sha256(b"pw", b"salt", 5, 32)
        self.assertNotEqual(base, pbkdf2_hmac_sha256(b"pW", b"salt", 5, 32))
        self.assertNotEqual(base, pbkdf2_hmac_sha256(b"pw", b"salT", 5, 32))
        self.assertNotEqual(base, pbkdf2_hmac_sha256(b"pw", b"salt", 6, 32))

    def test_str_password_is_utf8(self):
        self.assertEqual(pbkdf2_hmac_sha256("пароль", b"salt", 2, 16),
                         hashlib.pbkdf2_hmac("sha256", "пароль".encode("utf-8"), b"salt", 2, 16))

    def test_str_salt_hex_or_text(self):
        self.assertEqual(pbkdf2_hmac_sha256(b"pw", "73616c74", 2, 16),
                         pbkdf2_hmac_sha256(b"pw", b"salt", 2, 16))            # корректный hex
        self.assertEqual(pbkdf2_hmac_sha256(b"pw", "fixedappsalt", 2, 16),
                         pbkdf2_hmac_sha256(b"pw", b"fixedappsalt", 2, 16))    # не hex -> текст

    def test_bytearray_password(self):
        self.assertEqual(pbkdf2_hmac_sha256(bytearray(b"pw"), b"salt", 2, 16),
                         pbkdf2_hmac_sha256(b"pw", b"salt", 2, 16))

    def test_invalid_arguments(self):
        for args in ((b"p", b"s", 0, 16), (b"p", b"s", -1, 16), (b"p", b"s", 1, 0)):
            with self.assertRaises(ValueError):
                pbkdf2_hmac_sha256(*args)

    def test_many_iterations_against_hashlib(self):
        self.assertEqual(pbkdf2_hmac_sha256(b"password", b"saltsalt", 3000, 32),
                         hashlib.pbkdf2_hmac("sha256", b"password", b"saltsalt", 3000, 32))


class TestOpenSsl(unittest.TestCase):
    """TEST-4. Команда из ТЗ без digest считает SHA-1, а salt: трактует как текст;
    для SHA-256 нужны digest:SHA256 и hexsalt: (соль в hex)."""

    def test_matches_openssl_kdf(self):
        if not shutil.which("openssl"):
            self.skipTest("openssl не найден в PATH")
        salt_hex = "1234567890abcdef"
        cmd = ["openssl", "kdf", "-keylen", "32", "-kdfopt", "digest:SHA256",
               "-kdfopt", "pass:test", "-kdfopt", f"hexsalt:{salt_hex}",
               "-kdfopt", "iter:1000", "PBKDF2"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            self.skipTest("эта версия openssl не поддерживает команду kdf")
        theirs = "".join(result.stdout.split()).replace(":", "").lower()
        ours = pbkdf2_hmac_sha256(b"test", bytes.fromhex(salt_hex), 1000, 32).hex()
        self.assertEqual(ours, theirs)


class TestRfc7914(unittest.TestCase):
    """Вектор PBKDF2-HMAC-SHA256 из RFC 7914 (раздел 11)."""

    def test_passwd_salt_c1_64(self):
        expected = ("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                    "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")
        self.assertEqual(pbkdf2_hmac_sha256(b"passwd", b"salt", 1, 64).hex(), expected)


if __name__ == "__main__":
    unittest.main()
