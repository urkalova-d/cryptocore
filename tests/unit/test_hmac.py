"""Юнит-тесты HMAC: ключи разной длины, потоковый режим, сверка со стандартной библиотекой."""
import hashlib
import hmac as std_hmac
import unittest

from cryptocore.mac import HMAC
from src.mac.hmac import get_hash_function


class TestHmac(unittest.TestCase):
    def test_key_lengths_against_stdlib(self):
        for klen in (0, 1, 31, 32, 63, 64, 65, 200):
            key = bytes(range(256))[:klen] if klen <= 256 else b""
            with self.subTest(klen=klen):
                self.assertEqual(HMAC(key, "sha256").compute(b"msg"),
                                 std_hmac.new(key, b"msg", hashlib.sha256).hexdigest())

    def test_sha3_variant(self):
        key = b"k" * 20
        self.assertEqual(HMAC(key, "sha3-256").compute(b"data"),
                         std_hmac.new(key, b"data", hashlib.sha3_256).hexdigest())

    def test_streaming_equals_oneshot(self):
        mac = HMAC(b"key")
        for part in (b"ab", b"", b"cdef" * 50):
            mac.update(part)
        self.assertEqual(mac.hexdigest(), HMAC(b"key").compute(b"ab" + b"cdef" * 50))

    def test_digest_does_not_change_state(self):
        mac = HMAC(b"key")
        mac.update(b"abc")
        self.assertEqual(mac.digest(), mac.digest())
        mac.update(b"d")
        self.assertEqual(mac.hexdigest(), HMAC(b"key").compute(b"abcd"))

    def test_compute_ignores_prior_updates(self):
        mac = HMAC(b"key")
        mac.update(b"junk")
        self.assertEqual(mac.compute(b"m"), HMAC(b"key").compute(b"m"))
        self.assertEqual(mac.compute_bytes(b"m").hex(), mac.compute(b"m"))

    def test_different_key_or_message_changes_tag(self):
        base = HMAC(b"key").compute(b"m")
        self.assertNotEqual(base, HMAC(b"kez").compute(b"m"))
        self.assertNotEqual(base, HMAC(b"key").compute(b"n"))

    def test_unknown_hash(self):
        with self.assertRaises(ValueError):
            HMAC(b"k", "md5")
        with self.assertRaises(ValueError):
            get_hash_function("sha1")


if __name__ == "__main__":
    unittest.main()
