"""Юнит-тесты режимов на уровне библиотеки: round-trip, дополнение, ошибки длины."""
import unittest

from cryptocore import modes
from src.modes.common import pkcs7_pad, pkcs7_unpad

KEY = bytes(range(16))
IV = bytes(range(16, 32))
LENGTHS = [0, 1, 15, 16, 17, 31, 32, 33, 100]
PAIRS = {
    "cbc": (modes.encrypt_cbc, modes.decrypt_cbc),
    "cfb": (modes.encrypt_cfb, modes.decrypt_cfb),
    "ofb": (modes.encrypt_ofb, modes.decrypt_ofb),
    "ctr": (modes.encrypt_ctr, modes.decrypt_ctr),
}


class TestRoundTrip(unittest.TestCase):
    def test_ecb(self):
        for n in LENGTHS:
            data = bytes(i % 251 for i in range(n))
            self.assertEqual(modes.decrypt_ecb(KEY, modes.encrypt_ecb(KEY, data)), data)

    def test_iv_modes(self):
        for name, (enc, dec) in PAIRS.items():
            for n in LENGTHS:
                with self.subTest(mode=name, length=n):
                    data = bytes(i % 251 for i in range(n))
                    self.assertEqual(dec(KEY, IV, enc(KEY, IV, data)), data)

    def test_ciphertext_length(self):
        # блочные режимы с PKCS#7 всегда добавляют хотя бы байт; потоковые длину сохраняют
        self.assertEqual(len(modes.encrypt_ecb(KEY, b"a" * 16)), 32)
        self.assertEqual(len(modes.encrypt_cbc(KEY, IV, b"a" * 15)), 16)
        for name in ("cfb", "ofb", "ctr"):
            self.assertEqual(len(PAIRS[name][0](KEY, IV, b"a" * 17)), 17)

    def test_ecb_equal_blocks_leak(self):
        out = modes.encrypt_ecb(KEY, b"A" * 32)
        self.assertEqual(out[:16], out[16:32])

    def test_cbc_equal_blocks_hidden(self):
        out = modes.encrypt_cbc(KEY, IV, b"A" * 32)
        self.assertNotEqual(out[:16], out[16:32])

    def test_ctr_counter_wraps(self):
        iv = b"\xff" * 16
        data = b"x" * 48
        self.assertEqual(modes.decrypt_ctr(KEY, iv, modes.encrypt_ctr(KEY, iv, data)), data)


class TestErrors(unittest.TestCase):
    def test_ecb_bad_length(self):
        with self.assertRaises(ValueError):
            modes.decrypt_ecb(KEY, b"x" * 15)

    def test_cbc_bad_length(self):
        with self.assertRaises(ValueError):
            modes.decrypt_cbc(KEY, IV, b"x" * 17)

    def test_bad_padding(self):
        good = modes.encrypt_cbc(KEY, IV, b"hello")
        bad = bytearray(good)
        bad[-1] ^= 0x55      # портим последний блок -> дополнение почти наверняка неверно
        with self.assertRaises(ValueError):
            modes.decrypt_cbc(KEY, IV, bytes(bad)[:-16] + bytes(16))


class TestPkcs7(unittest.TestCase):
    def test_pad_unpad(self):
        for n in range(0, 40):
            data = b"z" * n
            padded = pkcs7_pad(data)
            self.assertEqual(len(padded) % 16, 0)
            self.assertGreater(len(padded), n)
            self.assertEqual(pkcs7_unpad(padded), data)

    def test_unpad_rejects(self):
        for bad in (b"", b"a" * 15, b"a" * 15 + b"\x00", b"a" * 15 + b"\x11",
                    b"a" * 14 + b"\x01\x02"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    pkcs7_unpad(bad)


if __name__ == "__main__":
    unittest.main()
