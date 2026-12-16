"""CryptoCore - учебная криптографическая библиотека (AES-128, хэши, MAC, KDF, AEAD).

Публичный API разбит по подмодулям:

    cryptocore.aes      - блочный шифр AES-128 (encrypt_block / decrypt_block)
    cryptocore.modes    - режимы ECB, CBC, CFB, OFB, CTR, GCM и Encrypt-then-MAC
    cryptocore.hash     - SHA-256, SHA3-256, хэширование файлов
    cryptocore.mac      - HMAC-SHA256 и AES-CMAC
    cryptocore.kdf      - PBKDF2-HMAC-SHA256 и иерархия ключей
    cryptocore.csprng   - криптографически стойкие случайные байты

Это тонкий слой над пакетом src (реализация остаётся там): имена здесь - то,
на что можно полагаться между версиями.
"""

__version__ = "1.0.0"

__all__ = ["aes", "modes", "hash", "mac", "kdf", "csprng", "__version__"]
