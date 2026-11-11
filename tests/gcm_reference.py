"""Эталонный AES-GCM из сторонней библиотеки для сверки (TEST-8).

`openssl enc -aes-128-gcm` не работает: утилита enc не поддерживает AEAD-шифры
("AEAD ciphers not supported"). Поэтому сверяемся с библиотекой: pycryptodome
(он и так нужен проекту) либо cryptography (на базе OpenSSL).
"""


def reference_encrypt(key, nonce, plaintext, aad):
    """Вернуть шифротекст || тег от эталонной библиотеки или None, если её нет."""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).encrypt(nonce, plaintext, aad or None)
    except ImportError:
        pass
    try:
        from Crypto.Cipher import AES
        if hasattr(AES, "MODE_GCM"):
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            cipher.update(aad)
            ciphertext, tag = cipher.encrypt_and_digest(plaintext)
            return ciphertext + tag
    except ImportError:
        pass
    return None
