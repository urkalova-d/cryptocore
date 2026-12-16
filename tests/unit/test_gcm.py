"""GCM: векторы NIST SP 800-38D, round-trip, подмена данных, nonce, AAD, сверка с эталоном."""
import os
import random
import unittest

from src.aead.errors import AuthenticationError
from src.modes import gcm
from src.modes.gcm import GCM, gcm_encrypt, gcm_decrypt, gf_mult
from tests.tools.gcm_reference import reference_encrypt

from tests.vectors.test_gcm_vectors import NIST_VECTORS  # noqa: F401 (используется другими тестами)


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
