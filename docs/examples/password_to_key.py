"""Пример: ключ шифрования из пароля (PBKDF2) и иерархия ключей.

Запуск из корня проекта:  python docs/examples/password_to_key.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf import pbkdf2_hmac_sha256, derive_key
from cryptocore.modes import gcm_encrypt, gcm_decrypt


def main():
    salt = generate_random_bytes(16)         # соль хранится рядом с данными
    master = pbkdf2_hmac_sha256("correct horse battery staple", salt, 2000, 16)  # в жизни >= 100000
    key = derive_key(master, "file-encryption", 16)          # отдельный ключ под конкретную задачу
    nonce = generate_random_bytes(12)
    blob = gcm_encrypt(key, nonce, b"data")
    print("Расшифровано:", gcm_decrypt(key, nonce, blob))


if __name__ == "__main__":
    main()
