"""Пример: хэш и HMAC файла (порциями) и безопасное сравнение меток.

Запуск из корня проекта:  python docs/examples/hash_and_hmac.py
"""
import os
import secrets
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cryptocore.hash import SHA256, hash_file
from cryptocore.mac import HMAC


def main():
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, "data.bin")
        with open(path, "wb") as f:
            f.write(b"important data" * 1000)

        print("SHA-256:", hash_file(SHA256(), path))
        tag = hash_file(HMAC(key, "sha256"), path)
        print("HMAC   :", tag)

        again = hash_file(HMAC(key, "sha256"), path)
        print("Метка верна:", secrets.compare_digest(tag, again))   # не ==, а постоянное время


if __name__ == "__main__":
    main()
