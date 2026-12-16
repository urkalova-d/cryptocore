"""Режим CTR """
from .common import BLOCK_SIZE, xor_bytes, new_block_cipher


def _increment_counter(counter_int: int) -> int:
    """Увеличить 128-битный счётчик на 1 по модулю 2^128."""
    return (counter_int + 1) % (2 ** (BLOCK_SIZE * 8))


def _ctr_transform(key: bytes, iv: bytes, data: bytes) -> bytes:
    """Наложить на данные гамму CTR (шифрование и расшифрование совпадают)."""
    cipher = new_block_cipher(key)

    result = bytearray()
    counter = int.from_bytes(iv, byteorder="big")
    for offset in range(0, len(data), BLOCK_SIZE):
        chunk = data[offset:offset + BLOCK_SIZE]
        counter_block = counter.to_bytes(BLOCK_SIZE, byteorder="big")
        keystream = cipher.encrypt(counter_block)
        result += xor_bytes(chunk, keystream[:len(chunk)])
        counter = _increment_counter(counter)

    return bytes(result)


def encrypt_ctr(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Зашифровать в режиме CTR (без дополнения); iv - начальное значение счётчика."""
    return _ctr_transform(key, iv, plaintext)


def decrypt_ctr(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Расшифровать режим CTR (операция идентична шифрованию)."""
    return _ctr_transform(key, iv, ciphertext)
