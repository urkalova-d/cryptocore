"""Режим OFB"""
from .common import BLOCK_SIZE, xor_bytes, new_block_cipher


def _ofb_transform(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Наложить на данные гамму OFB (шифрование и расшифрование совпадают)."""
    cipher = new_block_cipher(key)

    result = bytearray()
    feedback = iv
    for offset in range(0, len(data), BLOCK_SIZE):
        chunk = data[offset:offset + BLOCK_SIZE]
        feedback = cipher.encrypt(feedback)
        result += xor_bytes(chunk, feedback[:len(chunk)])

    return bytes(result)


def encrypt_ofb(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Зашифровать в режиме OFB (без дополнения); IV не входит в результат."""
    return _ofb_transform(key, iv, plaintext)


def decrypt_ofb(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Расшифровать режим OFB (операция идентична шифрованию)."""
    return _ofb_transform(key, iv, ciphertext)
