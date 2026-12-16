"""Блочный шифр AES-128: шифрование и расшифрование одного 16-байтового блока."""
from src.modes.common import BLOCK_SIZE, new_block_cipher

KEY_SIZE = 16          # AES-128
BLOCK_SIZE = BLOCK_SIZE

__all__ = ["encrypt_block", "decrypt_block", "KEY_SIZE", "BLOCK_SIZE"]


def _check(key, block):
    """Проверить типы и длины ключа и блока; ValueError/TypeError при нарушении."""
    if not isinstance(key, (bytes, bytearray)) or not isinstance(block, (bytes, bytearray)):
        raise TypeError("key and block must be bytes")
    if len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes (AES-128), got {len(key)}")
    if len(block) != BLOCK_SIZE:
        raise ValueError(f"block must be {BLOCK_SIZE} bytes, got {len(block)}")


def encrypt_block(key: bytes, block: bytes) -> bytes:
    """Зашифровать один 16-байтовый блок ключом AES-128 (без режима и дополнения)."""
    _check(key, block)
    return new_block_cipher(bytes(key)).encrypt(bytes(block))


def decrypt_block(key: bytes, block: bytes) -> bytes:
    """Расшифровать один 16-байтовый блок ключом AES-128 (без режима и дополнения)."""
    _check(key, block)
    return new_block_cipher(bytes(key)).decrypt(bytes(block))
