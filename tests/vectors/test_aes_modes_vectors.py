"""KAT TEST-2: AES-128 и режимы ECB/CBC/CFB/OFB/CTR по NIST FIPS-197 и SP 800-38A (F.1-F.5)."""
import unittest

from cryptocore.aes import encrypt_block, decrypt_block
from cryptocore.modes import (encrypt_ecb, decrypt_ecb, encrypt_cbc, decrypt_cbc,
                              encrypt_cfb, decrypt_cfb, encrypt_ofb, decrypt_ofb,
                              encrypt_ctr, decrypt_ctr)

KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
IV = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
CTR0 = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")      # начальный счётчик F.5
PLAIN = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710")

# шифротекст четырёх блоков из SP 800-38A (для CBC/ECB дополнение PKCS#7 даёт ещё один блок)
CIPHER = {
    "ecb": "3ad77bb40d7a3660a89ecaf32466ef97" "f5d3d58503b9699de785895a96fdbaaf"
           "43b1cd7f598ece23881b00e3ed030688" "7b0c785e27e8ad3f8223207104725dd4",
    "cbc": "7649abac8119b246cee98e9b12e9197d" "5086cb9b507219ee95db113a917678b2"
           "73bed6b8e3c1743b7116e69e22229516" "3ff1caa1681fac09120eca307586e1a7",
    "cfb": "3b3fd92eb72dad20333449f8e83cfb4a" "c8a64537a0b3a93fcde3cdad9f1ce58b"
           "26751f67a3cbb140b1808cf187a4f4df" "c04b05357c5d1c0eeac4c66f9ff7f2e6",
    "ofb": "3b3fd92eb72dad20333449f8e83cfb4a" "7789508d16918f03f53c52dac54ed825"
           "9740051e9c5fecf64344f7a82260edcc" "304c6528f659c77866a510d9c1d6ae5e",
    "ctr": "874d6191b620e3261bef6864990db6ce" "9806f66b7970fdff8617187bb9fffdff"
           "5ae4df3edbd5d35e5b4f09020db03eab" "1e031dda2fbe03d1792170a0f3009cee",
}


class TestFips197(unittest.TestCase):
    def test_appendix_c1_block(self):
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        plain = bytes.fromhex("00112233445566778899aabbccddeeff")
        cipher = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(encrypt_block(key, plain), cipher)
        self.assertEqual(decrypt_block(key, cipher), plain)

    def test_sp800_38a_ecb_first_block(self):
        self.assertEqual(encrypt_block(KEY, PLAIN[:16]).hex(), CIPHER["ecb"][:32])


class TestSp80038a(unittest.TestCase):
    def test_ecb(self):
        # библиотека добавляет PKCS#7, поэтому после 64 байт идёт ещё один блок
        out = encrypt_ecb(KEY, PLAIN)
        self.assertEqual(out[:64].hex(), CIPHER["ecb"])
        self.assertEqual(decrypt_ecb(KEY, out), PLAIN)

    def test_cbc(self):
        out = encrypt_cbc(KEY, IV, PLAIN)
        self.assertEqual(out[:64].hex(), CIPHER["cbc"])
        self.assertEqual(decrypt_cbc(KEY, IV, out), PLAIN)

    def test_cfb128(self):
        self.assertEqual(encrypt_cfb(KEY, IV, PLAIN).hex(), CIPHER["cfb"])
        self.assertEqual(decrypt_cfb(KEY, IV, bytes.fromhex(CIPHER["cfb"])), PLAIN)

    def test_ofb(self):
        self.assertEqual(encrypt_ofb(KEY, IV, PLAIN).hex(), CIPHER["ofb"])
        self.assertEqual(decrypt_ofb(KEY, IV, bytes.fromhex(CIPHER["ofb"])), PLAIN)

    def test_ctr(self):
        self.assertEqual(encrypt_ctr(KEY, CTR0, PLAIN).hex(), CIPHER["ctr"])
        self.assertEqual(decrypt_ctr(KEY, CTR0, bytes.fromhex(CIPHER["ctr"])), PLAIN)


if __name__ == "__main__":
    unittest.main()
