"""KAT GCM: тестовые случаи 1-6 из NIST SP 800-38D (McGrew-Viega)."""
import unittest

from src.modes.gcm import gcm_encrypt, gcm_decrypt

_P = ("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
_C = ("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
      "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985")
_K = "feffe9928665731c6d6a8f9467308308"
_A = "feedfacedeadbeeffeedfacedeadbeefabaddad2"

# (ключ, nonce, открытый текст, AAD, шифротекст, тег) - тестовые случаи 1-6 из
# спецификации GCM (McGrew, Viega), вошедшие в NIST SP 800-38D. Разные длины
# AAD (0 и 20 байт), сообщения (0, 16, 60, 64 байта) и nonce (12, 8, 60 байт).
NIST_VECTORS = [
    ("00" * 16, "00" * 12, "", "", "", "58e2fccefa7e3061367f1d57a4e7455a"),
    ("00" * 16, "00" * 12, "00" * 16, "", "0388dace60b6a392f328c2b971b2fe78",
     "ab6e47d42cec13bdf53a67b21257bddf"),
    (_K, "cafebabefacedbaddecaf888", _P, "", _C, "4d5c2af327cd64a62cf35abd2ba6fab4"),
    (_K, "cafebabefacedbaddecaf888", _P[:120], _A, _C[:120],
     "5bc94fbc3221a5db94fae95ae7121a47"),
    (_K, "cafebabefacedbad", _P[:120], _A,
     "61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c7423"
     "73806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f4598",
     "3612d2e79e3b0785561be14aaca2fccb"),
    (_K,
     "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
     "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
     _P[:120], _A,
     "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca7"
     "01e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5",
     "619cc5aefffe0bfa462af43c1699d050"),
]


class TestKnownAnswer(unittest.TestCase):
    def test_nist_vectors_encrypt(self):
        for i, (k, n, p, a, c, t) in enumerate(NIST_VECTORS, 1):
            with self.subTest(case=i):
                out = gcm_encrypt(bytes.fromhex(k), bytes.fromhex(n), bytes.fromhex(p),
                                  bytes.fromhex(a))
                self.assertEqual(out.hex(), c + t)

    def test_nist_vectors_decrypt(self):
        for i, (k, n, p, a, c, t) in enumerate(NIST_VECTORS, 1):
            with self.subTest(case=i):
                out = gcm_decrypt(bytes.fromhex(k), bytes.fromhex(n), bytes.fromhex(c + t),
                                  bytes.fromhex(a))
                self.assertEqual(out.hex(), p)


if __name__ == "__main__":
    unittest.main()
