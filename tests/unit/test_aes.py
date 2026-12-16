"""Юнит-тесты cryptocore.aes: блок AES-128 и проверка входных данных."""
import unittest

from cryptocore.aes import encrypt_block, decrypt_block, KEY_SIZE, BLOCK_SIZE

KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
BLOCK = bytes.fromhex("00112233445566778899aabbccddeeff")


class TestAesBlock(unittest.TestCase):
    def test_constants(self):
        self.assertEqual((KEY_SIZE, BLOCK_SIZE), (16, 16))

    def test_roundtrip(self):
        self.assertEqual(decrypt_block(KEY, encrypt_block(KEY, BLOCK)), BLOCK)

    def test_accepts_bytearray(self):
        self.assertEqual(encrypt_block(bytearray(KEY), bytearray(BLOCK)), encrypt_block(KEY, BLOCK))

    def test_bad_key_length(self):
        for n in (0, 8, 15, 17, 24, 32):
            with self.subTest(n=n):
                with self.assertRaises(ValueError):
                    encrypt_block(b"k" * n, BLOCK)
                with self.assertRaises(ValueError):
                    decrypt_block(b"k" * n, BLOCK)

    def test_bad_block_length(self):
        for n in (0, 15, 17, 32):
            with self.subTest(n=n):
                with self.assertRaises(ValueError):
                    encrypt_block(KEY, b"b" * n)
                with self.assertRaises(ValueError):
                    decrypt_block(KEY, b"b" * n)

    def test_wrong_types(self):
        with self.assertRaises(TypeError):
            encrypt_block("0" * 16, BLOCK)
        with self.assertRaises(TypeError):
            encrypt_block(KEY, "0" * 16)


if __name__ == "__main__":
    unittest.main()
