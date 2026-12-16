"""Иерархия ключей: несколько независимых ключей из одного мастер-ключа (KDF-5).

Это УПРОЩЁННАЯ схема из ТЗ, а не RFC 5869 HKDF (там два шага Extract и Expand
и поле info). Здесь ключ строится счётчиком:

    T_i = HMAC-SHA256(master_key, context || INT_32_BE(i)),  i = 1, 2, ...
    ключ = T_1 || T_2 || ... , обрезанный до нужной длины

Контекст - уникальное имя назначения ключа ("encryption", "authentication").
Разные контексты дают независимые ключи, поэтому утечка одного не раскрывает
остальные и не раскрывает мастер-ключ.
"""
from src.mac.hmac import HMAC

HASH_LEN = 32   # длина выхода HMAC-SHA256
MAX_LENGTH = (2 ** 32 - 1) * HASH_LEN   # 4-байтовый счётчик блоков не должен переполниться


def derive_key(master_key, context, length=32):
    """Детерминированно получить ключ нужной длины из мастер-ключа и контекста."""
    if isinstance(context, str):
        context = context.encode("utf-8")
    if length < 0:
        raise ValueError("length must not be negative")
    if length > MAX_LENGTH:
        raise ValueError("length is too large")

    prf = HMAC(bytes(master_key), "sha256")
    derived = b""
    counter = 1
    while len(derived) < length:
        derived += prf.compute_bytes(context + counter.to_bytes(4, "big"))
        counter += 1
    return derived[:length]
