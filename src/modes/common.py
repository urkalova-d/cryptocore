"""вспомогательные функции для режимов работы AES"""
from Crypto.Cipher import AES

BLOCK_SIZE = 16  # размер блока AES в байтах, одинаков для всех режимов


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Побайтовый XOR. Длины a и b должны совпадать (или b длиннее — лишнее отбросится)."""
    return bytes(x ^ y for x, y in zip(a, b))


def pkcs7_pad(data: bytes) -> bytes:
    """Дополнить `data` до кратности BLOCK_SIZE по правилам PKCS#7."""
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes) -> bytes:
    """Проверить и убрать PKCS#7 padding."""
    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError("Invalid padded data length")

    pad_len = data[-1]
    if pad_len < 1 or pad_len > BLOCK_SIZE:
        raise ValueError("Invalid PKCS#7 padding")

    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid PKCS#7 padding")

    return data[:-pad_len]


def new_block_cipher(key: bytes):
    """Вернуть объект, чей encrypt()/decrypt() шифрует/дешифрует ровно один блок.

    Используем AES.MODE_ECB из pycryptodome не как готовый режим для всего
    файла, а как способ получить доступ к самому примитиву AES (шифрование
    одного независимого 16-байтового блока). Вся логика сцепления блоков —
    в CBC/CFB/OFB/CTR — реализована руками в соответствующих модулях.
    """
    return AES.new(key, AES.MODE_ECB)
