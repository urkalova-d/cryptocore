"""TEST-5: пропускная способность режимов AES-128 и сравнение с pycryptodome/OpenSSL.

    python -m tests.benchmarks.benchmark_aes                # 1 МБ на режим
    python -m tests.benchmarks.benchmark_aes --size-mb 4    # свой размер
    python -m tests.benchmarks.benchmark_aes --output aes.md

Режимы написаны на чистом Python поверх одноблочного AES, поэтому они на
порядки медленнее оптимизированных библиотек - это ожидаемо и в таблице видно.
"""
import argparse
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.modes.cbc import encrypt_cbc
from src.modes.cfb import encrypt_cfb
from src.modes.ctr import encrypt_ctr
from src.modes.ecb import encrypt_ecb
from src.modes.gcm import gcm_encrypt
from src.modes.ofb import encrypt_ofb

KEY = bytes(range(16))
IV = bytes(range(16, 32))


def measure(func, data):
    """Вернуть время выполнения func(data) в секундах."""
    start = time.perf_counter()
    func(data)
    return time.perf_counter() - start


def reference_speed(data):
    """МБ/с эталонного AES-CBC из pycryptodome (если доступен), иначе None."""
    try:
        from Crypto.Cipher import AES
        cipher = AES.new(KEY, AES.MODE_CBC, iv=IV)
        elapsed = measure(cipher.encrypt, data[:len(data) // 16 * 16])
        return len(data) / 1e6 / elapsed
    except Exception:           # эталон необязателен
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Бенчмарк режимов AES-128")
    parser.add_argument("--size-mb", type=float, default=1.0, help="размер данных, МБ")
    parser.add_argument("--output", help="сохранить таблицу в файл (Markdown)")
    args = parser.parse_args(argv)

    data = os.urandom(int(args.size_mb * 1_000_000))
    cases = [
        ("ECB", lambda d: encrypt_ecb(KEY, d)), ("CBC", lambda d: encrypt_cbc(KEY, IV, d)),
        ("CFB", lambda d: encrypt_cfb(KEY, IV, d)), ("OFB", lambda d: encrypt_ofb(KEY, IV, d)),
        ("CTR", lambda d: encrypt_ctr(KEY, IV, d)), ("GCM", lambda d: gcm_encrypt(KEY, IV[:12], d)),
    ]
    lines = [f"Python {platform.python_version()}, {platform.platform()}, данные {args.size_mb} МБ", "",
             "| Режим | Время, с | МБ/с |", "|---|---|---|"]
    for name, func in cases:
        seconds = measure(func, data)
        lines.append(f"| {name} | {seconds:.2f} | {args.size_mb / seconds:.3f} |")
    ref = reference_speed(data)
    if ref:
        lines.append(f"| pycryptodome CBC (эталон) | - | {ref:.0f} |")
    text = "\n".join(lines)
    print(text)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
