"""KAT TEST-2: SHA-256 (FIPS 180-4) и SHA3-256 (FIPS 202), примеры NIST."""
import unittest

from cryptocore.hash import SHA256, SHA3_256

LONG = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"   # 448 бит из FIPS

SHA256_VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (LONG, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    (b"a" * 1000000, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"),
]
SHA3_256_VECTORS = [
    (b"", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
    (b"abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"),
    (LONG, "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"),
    (b"a" * 1000000, "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1"),
]


class TestHashVectors(unittest.TestCase):
    def test_sha256(self):
        for msg, digest in SHA256_VECTORS:
            with self.subTest(length=len(msg)):
                self.assertEqual(SHA256().hash(msg), digest)

    def test_sha3_256(self):
        for msg, digest in SHA3_256_VECTORS:
            with self.subTest(length=len(msg)):
                self.assertEqual(SHA3_256().hash(msg), digest)


if __name__ == "__main__":
    unittest.main()
