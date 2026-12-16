"""Пример: шифрование и расшифрование файла в GCM через API библиотеки.

Запуск из корня проекта:  python docs/examples/encrypt_file_gcm.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cryptocore.csprng import generate_random_bytes
from cryptocore.modes import GCM, AuthenticationError


def main():
    key = generate_random_bytes(16)
    header = b"format-v1"                     # AAD: не шифруется, но защищена тегом
    with tempfile.TemporaryDirectory() as folder:
        source = os.path.join(folder, "secret.txt")
        packed = os.path.join(folder, "secret.gcm")
        with open(source, "wb") as f:
            f.write("Секретное сообщение".encode("utf-8"))

        with open(source, "rb") as f:
            blob = GCM(key).encrypt(f.read(), header)         # nonce || шифротекст || тег
        with open(packed, "wb") as f:
            f.write(blob)

        with open(packed, "rb") as f:
            print("Расшифровано:", GCM(key).decrypt(f.read(), header).decode("utf-8"))

        broken = bytearray(blob)
        broken[20] ^= 1                                       # портим один бит
        try:
            GCM(key).decrypt(bytes(broken), header)
        except AuthenticationError:
            print("Подмена обнаружена, данные отвергнуты")


if __name__ == "__main__":
    main()
