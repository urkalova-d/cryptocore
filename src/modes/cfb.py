"""Режим CFB """
from .common import BLOCK_SIZE, xor_bytes, new_block_cipher


def encrypt_cfb(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Зашифровать в режиме CFB-128 (без дополнения); IV не входит в результат."""
    cipher = new_block_cipher(key)

    ciphertext = bytearray()
    feedback = iv
    for offset in range(0, len(plaintext), BLOCK_SIZE):
        block = plaintext[offset:offset + BLOCK_SIZE]
        keystream = cipher.encrypt(feedback)[:len(block)]
        enc_block = xor_bytes(block, keystream)
        ciphertext += enc_block
        feedback = enc_block

    return bytes(ciphertext)


def decrypt_cfb(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Расшифровать режим CFB-128 (без дополнения)."""
    cipher = new_block_cipher(key)

    plaintext = bytearray()
    feedback = iv
    for offset in range(0, len(ciphertext), BLOCK_SIZE):
        block = ciphertext[offset:offset + BLOCK_SIZE]
        keystream = cipher.encrypt(feedback)[:len(block)]
        dec_block = xor_bytes(block, keystream)
        plaintext += dec_block
        feedback = block

    return bytes(plaintext)
