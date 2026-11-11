"""GCM: векторы NIST SP 800-38D, round-trip, подмена данных, nonce, AAD, сверка с эталоном."""
import os
import random
import unittest

from src.aead.errors import AuthenticationError
from src.modes import gcm
from src.modes.gcm import GCM, gcm_encrypt, gcm_decrypt, gf_mult
from tests.gcm_reference import reference_encrypt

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


class TestFieldMultiplication(unittest.TestCase):
    def test_table_version_matches_bitwise(self):
        rnd = random.Random(1)
        for _ in range(100):
            h, x = rnd.getrandbits(128), rnd.getrandbits(128)
            self.assertEqual(gcm._mult_h(gcm._build_tables(h), x), gf_mult(x, h))

    def test_field_properties(self):
        one = 1 << 127                       # нейтральный элемент в отражённом представлении
        rnd = random.Random(2)
        for _ in range(20):
            a, b = rnd.getrandbits(128), rnd.getrandbits(128)
            self.assertEqual(gf_mult(a, one), a)
            self.assertEqual(gf_mult(a, b), gf_mult(b, a))
            self.assertEqual(gf_mult(a, 0), 0)


class TestRoundTrip(unittest.TestCase):
    def test_roundtrip_various_lengths(self):
        key = os.urandom(16)
        for p_len in (0, 1, 15, 16, 17, 31, 32, 100, 5000):
            for a_len in (0, 1, 16, 33):
                with self.subTest(p=p_len, a=a_len):
                    plaintext, aad = os.urandom(p_len), os.urandom(a_len)
                    data = GCM(key).encrypt(plaintext, aad)
                    self.assertEqual(len(data), 12 + p_len + 16)     # nonce || C || tag
                    self.assertEqual(GCM(key).decrypt(data, aad), plaintext)

    def test_other_nonce_lengths(self):
        key = os.urandom(16)
        for n_len in (1, 8, 11, 13, 16, 60):
            nonce = os.urandom(n_len)
            data = GCM(key, nonce).encrypt(b"message", b"aad")
            self.assertEqual(GCM(key, nonce).decrypt(data, b"aad"), b"message")

    def test_empty_aad_same_as_omitted(self):
        key, nonce = os.urandom(16), os.urandom(12)
        self.assertEqual(GCM(key, nonce).encrypt(b"text"), GCM(key, nonce).encrypt(b"text", b""))
        self.assertEqual(GCM(key, nonce).decrypt(GCM(key, nonce).encrypt(b"text", b""), b""),
                         b"text")

    def test_too_short_input(self):
        with self.assertRaises(ValueError):
            GCM(os.urandom(16), os.urandom(12)).decrypt(b"\x00" * 27)
        with self.assertRaises(ValueError):
            GCM(os.urandom(16), b"")


class TestTamper(unittest.TestCase):
    """TEST-3 и TEST-4: любое изменение данных, тега, nonce, AAD или ключа - отказ."""

    def setUp(self):
        self.key = os.urandom(16)
        self.aad = b"associated_data"
        self.data = GCM(self.key).encrypt(b"Another secret message", self.aad)

    def test_wrong_aad(self):
        for wrong in (b"wrong_aad", b"", self.aad + b"x", self.aad[:-1]):
            with self.assertRaises(AuthenticationError):
                GCM(self.key).decrypt(self.data, wrong)

    def test_every_bit_flip_is_detected(self):
        # меняем по одному биту во всех позициях: nonce, шифротекст и тег
        for byte in range(len(self.data)):
            for bit in range(8):
                tampered = bytearray(self.data)
                tampered[byte] ^= 1 << bit
                with self.assertRaises(AuthenticationError, msg=f"byte {byte} bit {bit}"):
                    GCM(self.key).decrypt(bytes(tampered), self.aad)

    def test_truncated_and_extended(self):
        for data in (self.data[:-1], self.data + b"\x00"):
            with self.assertRaises(AuthenticationError):
                GCM(self.key).decrypt(data, self.aad)

    def test_wrong_key(self):
        with self.assertRaises(AuthenticationError):
            GCM(os.urandom(16)).decrypt(self.data, self.aad)

    def test_no_plaintext_returned_on_failure(self):
        result = None
        with self.assertRaises(AuthenticationError):
            result = GCM(self.key).decrypt(self.data, b"wrong")
        self.assertIsNone(result)


class TestNonce(unittest.TestCase):
    def test_1000_unique_nonces(self):
        key = os.urandom(16)
        nonces = {GCM(key).nonce for _ in range(1000)}
        self.assertEqual(len(nonces), 1000)

    def test_nonce_is_12_bytes_and_used_in_output(self):
        gcm_obj = GCM(os.urandom(16))
        self.assertEqual(len(gcm_obj.nonce), 12)
        self.assertEqual(gcm_obj.encrypt(b"x")[:12], gcm_obj.nonce)

    def test_two_encryptions_differ(self):
        key = os.urandom(16)
        self.assertNotEqual(GCM(key).encrypt(b"same text"), GCM(key).encrypt(b"same text"))


class TestLargeAad(unittest.TestCase):
    """TEST-7: AAD подаётся порциями и даёт тот же результат, что и целиком."""

    def test_chunked_aad_equals_whole(self):
        key, nonce = os.urandom(16), os.urandom(12)
        aad = os.urandom(300_000)
        whole = gcm_encrypt(key, nonce, b"payload", aad)
        for size in (1, 7, 16, 1000, 65536):
            chunks = (aad[i:i + size] for i in range(0, len(aad), size))
            self.assertEqual(gcm_encrypt(key, nonce, b"payload", chunks), whole)

    def test_generated_stream_never_held_in_memory(self):
        # 3 МиБ AAD приходят из генератора по 64 КиБ; целиком в памяти их нет
        key, nonce = os.urandom(16), os.urandom(12)
        total, piece = 3 * 1024 * 1024, bytes(range(256)) * 256

        def stream():
            for _ in range(total // len(piece)):
                yield piece

        tag_stream = gcm_encrypt(key, nonce, b"", stream())
        tag_whole = gcm_encrypt(key, nonce, b"", piece * (total // len(piece)))
        self.assertEqual(tag_stream, tag_whole)
        self.assertEqual(len(tag_stream), 16)


class TestAgainstReference(unittest.TestCase):
    """TEST-8: сверка со сторонней реализацией GCM."""

    def test_random_inputs(self):
        if reference_encrypt(b"\x00" * 16, b"\x00" * 12, b"", b"") is None:
            self.skipTest("нет эталонной библиотеки (pycryptodome с GCM или cryptography)")
        for n_len in (12, 16):
            for a_len in (0, 5, 16, 100):
                for p_len in (0, 1, 16, 17, 1000, 70000):
                    key, nonce = os.urandom(16), os.urandom(n_len)
                    aad, plaintext = os.urandom(a_len), os.urandom(p_len)
                    with self.subTest(n=n_len, a=a_len, p=p_len):
                        self.assertEqual(gcm_encrypt(key, nonce, plaintext, aad),
                                         reference_encrypt(key, nonce, plaintext, aad))


if __name__ == "__main__":
    unittest.main()
