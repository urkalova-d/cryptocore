"""PBKDF2-HMAC-SHA256 с нуля по RFC 2898 (PKCS #5 v2.0) / RFC 8018 (KDF-1..4).

Идея: пароль слабый (мало энтропии), поэтому его не используют как ключ
напрямую. PBKDF2 растягивает пароль (key stretching): HMAC считается много раз
подряд, и каждая проверка догадки злоумышленника стоит ему `iterations`
вычислений вместо одного. Соль делает результат уникальным для каждого
пользователя и не даёт использовать готовые таблицы хэшей.

    DK = T1 || T2 || ... || T_dklen/hLen
    T_i = F(P, S, c, i) = U1 xor U2 xor ... xor Uc
    U1 = PRF(P, S || INT_32_BE(i)),   Uj = PRF(P, U_{j-1}),   PRF = HMAC-SHA256
"""
from src.mac.hmac import HMAC

HASH_LEN = 32                 # длина выхода SHA-256 в байтах
MAX_DKLEN = (2 ** 32 - 1) * HASH_LEN   # предел из RFC: счётчик блока - 32 бита


def _to_bytes_password(password):
    """Пароль: str -> UTF-8, bytes/bytearray берём как есть."""
    if isinstance(password, str):
        return password.encode("utf-8")
    return bytes(password)


def _to_bytes_salt(salt):
    """Соль: bytes берём как есть; str - hex (если это корректный hex), иначе UTF-8.

    Так задано в структуре из ТЗ. Правило неоднозначно (строка "abcd" может
    быть и текстом), поэтому командная строка этим не пользуется: там соль
    всегда hex и разбирается явно.
    """
    if isinstance(salt, str):
        try:
            if len(salt) % 2 == 0 and len(salt) > 0:
                return bytes.fromhex(salt)
        except ValueError:
            pass
        return salt.encode("utf-8")
    return bytes(salt)


def pbkdf2_hmac_sha256(password, salt, iterations, dklen):
    """Вернуть ровно dklen байт ключа (KDF-4) для пароля и соли произвольной длины (KDF-3)."""
    password = _to_bytes_password(password)
    salt = _to_bytes_salt(salt)
    if iterations < 1:
        raise ValueError("iterations must be at least 1")
    if dklen < 1:
        raise ValueError("dklen must be at least 1")
    if dklen > MAX_DKLEN:
        raise ValueError("dklen is too large")

    # HMAC считает состояния после K xor ipad / K xor opad один раз для пароля;
    # каждая итерация после этого - ровно два вызова функции сжатия SHA-256
    prf = HMAC(password, "sha256")

    blocks_needed = (dklen + HASH_LEN - 1) // HASH_LEN
    derived = []
    for i in range(1, blocks_needed + 1):
        # U1 = PRF(P, S || INT_32_BE(i))
        u = prf.compute_bytes(salt + i.to_bytes(4, "big"))
        # накопитель XOR держим целым числом: так быстрее, чем побайтно
        acc = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = prf.compute_bytes(u)                  # Uj = PRF(P, U_{j-1})
            acc ^= int.from_bytes(u, "big")           # T_i = U1 xor U2 xor ... xor Uc
        derived.append(acc.to_bytes(HASH_LEN, "big"))

    return b"".join(derived)[:dklen]
