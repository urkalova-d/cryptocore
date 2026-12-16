"""Encrypt-then-MAC (TEST-9): те же свойства, что и у GCM."""
import os
import unittest

from src.aead.errors import AuthenticationError
from src.aead.etm import etm_encrypt, etm_decrypt, derive_keys, TAG_SIZE
from src.mac.hmac import HMAC


class TestEtm(unittest.TestCase):
    def setUp(self):
        self.key, self.iv = os.urandom(16), os.urandom(16)

    def test_roundtrip_all_modes(self):
        for mode in ("ctr", "cbc", "cfb", "ofb"):
            for p_len in (0, 1, 16, 17, 1000):
                for aad in (b"", b"header"):
                    with self.subTest(mode=mode, p=p_len, aad=aad):
                        plaintext = os.urandom(p_len)
                        data = etm_encrypt(self.key, self.iv, plaintext, aad, mode)
                        self.assertEqual(etm_decrypt(self.key, self.iv, data, aad, mode), plaintext)

    def test_format_ciphertext_then_tag(self):
        data = etm_encrypt(self.key, self.iv, b"x" * 20, b"")
        self.assertEqual(len(data), 20 + TAG_SIZE)

    def test_tag_matches_hmac_definition(self):
        # метка = HMAC(K_m, IV || C || AAD || len(AAD)), K_m получен из мастер-ключа
        aad = b"abc"
        data = etm_encrypt(self.key, self.iv, b"hello world", aad)
        ciphertext, tag = data[:-TAG_SIZE], data[-TAG_SIZE:]
        _, mac_key = derive_keys(self.key)
        mac = HMAC(mac_key, "sha256")
        mac.update(self.iv + ciphertext + aad + (3).to_bytes(8, "big"))
        self.assertEqual(tag, mac.digest())

    def test_keys_are_separated(self):
        enc_key, mac_key = derive_keys(self.key)
        self.assertNotEqual(enc_key, self.key)
        self.assertNotEqual(enc_key, mac_key[:16])
        self.assertEqual(len(enc_key), 16)
        self.assertEqual(len(mac_key), 32)

    def test_every_bit_flip_is_detected(self):
        data = etm_encrypt(self.key, self.iv, b"Another secret", b"aad")
        for byte in range(len(data)):
            for bit in range(8):
                tampered = bytearray(data)
                tampered[byte] ^= 1 << bit
                with self.assertRaises(AuthenticationError):
                    etm_decrypt(self.key, self.iv, bytes(tampered), b"aad")

    def test_wrong_aad_key_iv(self):
        data = etm_encrypt(self.key, self.iv, b"message", b"aad")
        with self.assertRaises(AuthenticationError):
            etm_decrypt(self.key, self.iv, data, b"other")
        with self.assertRaises(AuthenticationError):
            etm_decrypt(os.urandom(16), self.iv, data, b"aad")
        flipped_iv = bytes([self.iv[0] ^ 1]) + self.iv[1:]
        with self.assertRaises(AuthenticationError):
            etm_decrypt(self.key, flipped_iv, data, b"aad")      # подмена IV не проходит

    def test_aad_boundary_is_unambiguous(self):
        # без длины AAD "C||AAD" можно было бы разрезать по-другому с той же меткой
        a = etm_encrypt(self.key, self.iv, b"", b"ab")
        b = etm_encrypt(self.key, self.iv, b"", b"a")
        self.assertNotEqual(a[-TAG_SIZE:], b[-TAG_SIZE:])

    def test_bad_arguments(self):
        with self.assertRaises(ValueError):
            etm_encrypt(self.key, b"short", b"x")
        with self.assertRaises(ValueError):
            etm_encrypt(self.key, self.iv, b"x", b"", "ecb")
        with self.assertRaises(ValueError):
            etm_decrypt(self.key, self.iv, b"\x00" * (TAG_SIZE - 1))


if __name__ == "__main__":
    unittest.main()
