"""Замер времени PBKDF2 для разного числа итераций (TEST-8).

Запуск из корня проекта:
    python -m tests.benchmarks.benchmark_pbkdf2                       # 10 000, 100 000, 1 000 000
    python -m tests.benchmarks.benchmark_pbkdf2 --iterations 10000 100000
    python -m tests.benchmarks.benchmark_pbkdf2 --output pbkdf2_bench.md

Время нашей реализации измеряется внутри процесса (без запуска интерпретатора),
эталон - hashlib.pbkdf2_hmac (C, OpenSSL). Результат совпадения ключей проверяется.
Печатает готовую markdown-таблицу, её можно вставить в README.
"""
import argparse
import hashlib
import platform
import sys
import time

from src.kdf.pbkdf2 import pbkdf2_hmac_sha256

PASSWORD = b"benchmark-password"
SALT = bytes(range(16))


def run(iterations_list, dklen=32):
    lines = [
        f"Окружение: {platform.platform()}, {platform.processor() or 'CPU н/д'}, "
        f"Python {platform.python_version()}",
        "",
        "| Итераций | cryptocore (чистый Python), с | hashlib (C), с | Медленнее в, раз | "
        "Итераций/с | Ключ совпал |",
        "|---|---|---|---|---|---|",
    ]
    all_ok = True
    for iterations in iterations_list:
        print(f"замер: {iterations} итераций ...", file=sys.stderr, flush=True)
        start = time.perf_counter()
        ours = pbkdf2_hmac_sha256(PASSWORD, SALT, iterations, dklen)
        our_time = time.perf_counter() - start

        start = time.perf_counter()
        reference = hashlib.pbkdf2_hmac("sha256", PASSWORD, SALT, iterations, dklen)
        ref_time = time.perf_counter() - start

        ok = ours == reference
        all_ok = all_ok and ok
        ratio = f"{our_time / ref_time:.0f}" if ref_time > 0 else "н/д"
        lines.append(f"| {iterations:,} | {our_time:.2f} | {ref_time:.3f} | {ratio} | "
                     f"{iterations / our_time:,.0f} | {'да' if ok else 'НЕТ'} |".replace(",", " "))
    return lines, all_ok


def main():
    parser = argparse.ArgumentParser(description="Замер скорости PBKDF2 (TEST-8)")
    parser.add_argument("--iterations", nargs="+", type=int, default=[10_000, 100_000, 1_000_000])
    parser.add_argument("--output", help="сохранить результат ещё и в этот файл (UTF-8)")
    args = parser.parse_args()

    lines, ok = run(args.iterations)
    text = "\n".join(lines)
    print(text)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
