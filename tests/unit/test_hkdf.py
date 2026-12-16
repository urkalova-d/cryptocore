"""Иерархия ключей derive_key: детерминизм (TEST-5) и разделение контекстов (TEST-6)."""
import hashlib
import hmac as std_hmac
import os
import unittest

from src.kdf.hkdf import derive_key


class TestDeriveKey(unittest.TestCase):
    def test_deterministic(self):                                    # TEST-5
        master = b"0" * 32
        self.assertEqual(derive_key(master, "encryption", 32), derive_key(master, "encryption", 32))

    def test_context_separation(self):                               # TEST-6
        master = os.urandom(32)
        contexts = ["encryption", "authentication", "signing", "encryption2", "Encryption", ""]
        keys = [derive_key(master, c, 32) for c in contexts]
        self.assertEqual(len(set(keys)), len(keys))
        # ключи не просто различаются: они не делят ни одного 32-байтового блока
        # и заметно отличаются побитово
        k1, k2 = derive_key(master, "encryption", 32), derive_key(master, "authentication", 32)
        differing_bits = bin(int.from_bytes(k1, "big") ^ int.from_bytes(k2, "big")).count("1")
        self.assertGreater(differing_bits, 80)                       # у независимых около 128 из 256

    def test_different_master_different_keys(self):
        self.assertNotEqual(derive_key(b"a" * 32, "ctx", 32), derive_key(b"b" * 32, "ctx", 32))

    def test_first_block_matches_definition(self):
        master = os.urandom(16)
        expected = std_hmac.new(master, b"encryption" + (1).to_bytes(4, "big"), hashlib.sha256).digest()
        self.assertEqual(derive_key(master, "encryption", 32), expected)

    def test_second_block_uses_counter_2(self):
        master = os.urandom(16)
        key = derive_key(master, "ctx", 64)
        second = std_hmac.new(master, b"ctx" + (2).to_bytes(4, "big"), hashlib.sha256).digest()
        self.assertEqual(key[32:], second)

    def test_arbitrary_lengths(self):
        master = b"m" * 32
        for length in list(range(0, 101)) + [255, 1000]:
            with self.subTest(length=length):
                self.assertEqual(len(derive_key(master, "ctx", length)), length)

    def test_shorter_key_is_prefix_of_longer(self):
        master = b"m" * 32
        self.assertEqual(derive_key(master, "ctx", 20), derive_key(master, "ctx", 70)[:20])

    def test_str_and_bytes_context_equal(self):
        self.assertEqual(derive_key(b"k" * 16, "encryption", 16),
                         derive_key(b"k" * 16, b"encryption", 16))

    def test_default_length_is_32(self):
        self.assertEqual(len(derive_key(b"k", "ctx")), 32)

    def test_negative_length(self):
        with self.assertRaises(ValueError):
            derive_key(b"k", "ctx", -1)

    def test_example_from_task(self):
        master = b"0" * 32
        key1, key2 = derive_key(master, "encryption", 32), derive_key(master, "authentication", 32)
        self.assertNotEqual(key1, key2)


if __name__ == "__main__":
    unittest.main()
