"""Юнит-тесты CMAC: ключ, потоковость, границы блоков."""
import unittest

from cryptocore.mac import CMAC

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")


class TestCmac(unittest.TestCase):
    def test_bad_key_length(self):
        for n in (0, 15, 17, 32):
            with self.assertRaises(ValueError):
                CMAC(b"k" * n)

    def test_streaming_any_split(self):
        data = bytes(range(100))
        whole = CMAC(KEY)
        whole.update(data)
        for cut in (0, 1, 15, 16, 17, 64, 99, 100):
            part = CMAC(KEY)
            part.update(data[:cut])
            part.update(data[cut:])
            self.assertEqual(part.digest(), whole.digest(), cut)

    def test_digest_idempotent_and_hex(self):
        mac = CMAC(KEY)
        mac.update(b"abc")
        self.assertEqual(mac.digest(), mac.digest())
        self.assertEqual(mac.hexdigest(), mac.digest().hex())
        self.assertEqual(len(mac.digest()), 16)

    def test_message_change(self):
        a, b = CMAC(KEY), CMAC(KEY)
        a.update(b"x" * 16)
        b.update(b"x" * 15 + b"y")
        self.assertNotEqual(a.digest(), b.digest())


if __name__ == "__main__":
    unittest.main()
