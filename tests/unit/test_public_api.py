"""Публичный API cryptocore.*: все имена из __all__ импортируются, версия, csprng, kdf."""
import importlib
import unittest

import cryptocore

SUBMODULES = ["aes", "modes", "hash", "mac", "kdf", "csprng"]


class TestPublicApi(unittest.TestCase):
    def test_version(self):
        self.assertRegex(cryptocore.__version__, r"^\d+\.\d+\.\d+$")

    def test_all_names_exist(self):
        for name in SUBMODULES:
            mod = importlib.import_module(f"cryptocore.{name}")
            for item in mod.__all__:
                with self.subTest(module=name, name=item):
                    self.assertTrue(hasattr(mod, item))

    def test_public_callables_have_docstrings(self):
        for name in SUBMODULES:
            mod = importlib.import_module(f"cryptocore.{name}")
            for item in mod.__all__:
                obj = getattr(mod, item)
                if callable(obj):
                    with self.subTest(module=name, name=item):
                        self.assertTrue(obj.__doc__ and obj.__doc__.strip())

    def test_csprng(self):
        from cryptocore.csprng import generate_random_bytes
        self.assertEqual(len(generate_random_bytes(32)), 32)
        self.assertEqual(generate_random_bytes(0), b"")
        with self.assertRaises(ValueError):
            generate_random_bytes(-1)

    def test_csprng_unavailable(self):
        from unittest import mock
        from cryptocore.csprng import generate_random_bytes
        with mock.patch("os.urandom", side_effect=NotImplementedError):
            with self.assertRaises(RuntimeError):
                generate_random_bytes(8)

    def test_kdf_limits(self):
        from cryptocore.kdf import pbkdf2_hmac_sha256, derive_key
        for args in ((b"p", b"s", 0, 8), (b"p", b"s", 1, 0), (b"p", b"s", 1, 2 ** 40)):
            with self.assertRaises(ValueError):
                pbkdf2_hmac_sha256(*args)
        with self.assertRaises(ValueError):
            derive_key(b"k" * 16, "ctx", -1)
        with self.assertRaises(ValueError):
            derive_key(b"k" * 16, "ctx", 2 ** 40)
        self.assertEqual(len(derive_key(b"k" * 16, "ctx", 70)), 70)

    def test_gcm_and_etm_through_facade(self):
        from cryptocore.modes import gcm_encrypt, gcm_decrypt, etm_encrypt, etm_decrypt, AuthenticationError
        key, nonce = bytes(16), bytes(12)
        ct = gcm_encrypt(key, nonce, b"hi", b"aad")
        self.assertEqual(gcm_decrypt(key, nonce, ct, b"aad"), b"hi")
        with self.assertRaises(AuthenticationError):
            gcm_decrypt(key, nonce, ct, b"other")
        with self.assertRaises(ValueError):
            gcm_decrypt(key, nonce, b"short")
        iv = bytes(16)
        e = etm_encrypt(key, iv, b"hi", b"aad")
        self.assertEqual(etm_decrypt(key, iv, e, b"aad"), b"hi")
        with self.assertRaises(ValueError):
            etm_decrypt(key, b"x", e)
        with self.assertRaises(ValueError):
            etm_decrypt(key, iv, b"x")
        with self.assertRaises(ValueError):
            etm_encrypt(key, iv, b"x", cipher_mode="ofb2")


if __name__ == "__main__":
    unittest.main()
