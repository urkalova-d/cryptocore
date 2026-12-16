"""Замер скорости dgst в сравнении с системными утилитами (TEST-6)
и прогон на файле больше 1 ГБ (TEST-4).

Запуск из корня проекта:
    python -m tests.benchmarks.benchmark_hash                    # TEST-6, размеры по умолчанию
    python -m tests.benchmarks.benchmark_hash --sizes 0.1 1 5    # свои размеры, в МБ
    python -m tests.benchmarks.benchmark_hash --large            # TEST-4, файл 1100 МиБ (долго)
    python -m tests.benchmarks.benchmark_hash --output result.md # дополнительно сохранить в файл

Скрипт печатает готовую markdown-таблицу, её можно вставить в README.
Время измеряется для запуска процесса целиком (и у нашей утилиты, и у
системной), поэтому на очень маленьких файлах в него входит запуск интерпретатора.
"""
import argparse
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHUNK = 1024 * 1024  # пишем и читаем файлы по 1 МиБ, чтобы не держать их в памяти
ALGORITHMS = ["sha256", "sha3-256"]


def make_random_file(path, size_bytes):
    """Создать файл из случайных байт, записывая его порциями."""
    left = size_bytes
    with open(path, "wb") as f:
        while left > 0:
            n = min(CHUNK, left)
            f.write(os.urandom(n))
            left -= n


def reference_hash(algo, path):
    """Эталонный хэш из hashlib (читаем файл порциями)."""
    h = hashlib.new(algo.replace("-", "_"))
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def run_timed(cmd):
    """Запустить команду и вернуть (секунды, результат subprocess)."""
    start = time.perf_counter()
    result = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT)
    return time.perf_counter() - start, result


def our_command(algo, path):
    return [sys.executable, "-m", "src.main", "dgst", "--algorithm", algo, "--input", path]


def system_command(algo, path):
    """Вернуть (имя утилиты, команда) либо None, если подходящей утилиты нет."""
    if algo == "sha256":
        if os.name == "nt":
            return "certutil", ["certutil", "-hashfile", path, "SHA256"]
        if shutil.which("sha256sum"):
            return "sha256sum", ["sha256sum", path]
        if shutil.which("shasum"):
            return "shasum", ["shasum", "-a", "256", path]
        return None
    # SHA3-256 в штатных утилитах ОС обычно нет, берём OpenSSL
    if shutil.which("openssl"):
        return "openssl", ["openssl", "dgst", "-sha3-256", path]
    return None


def extract_hash(output):
    """Достать 64-символьный hex из вывода (certutil может печатать его с пробелами)."""
    text = output.lower().replace(" ", "")
    match = re.search(r"[0-9a-f]{64}", text)
    return match.group(0) if match else None


def environment_line():
    return (f"Окружение: {platform.platform()}, {platform.processor() or 'CPU н/д'}, "
            f"Python {platform.python_version()}")


def bench_one(algo, path, size_mb):
    """Замерить нашу утилиту и системную на одном файле, вернуть строку таблицы."""
    expected = reference_hash(algo, path)

    our_time, our_res = run_timed(our_command(algo, path))
    our_hash = our_res.stdout.split()[0] if our_res.returncode == 0 and our_res.stdout.split() else None
    ok = our_hash == expected

    sys_cmd = system_command(algo, path)
    if sys_cmd:
        sys_name, cmd = sys_cmd
        sys_time, sys_res = run_timed(cmd)
        ok = ok and extract_hash(sys_res.stdout) == expected
        sys_cell = f"{sys_time:.3f} ({sys_name})"
        ratio_cell = f"{our_time / sys_time:.0f}" if sys_time > 0 else "н/д"
    else:
        sys_cell, ratio_cell = "нет утилиты", "н/д"

    speed = size_mb / our_time if our_time > 0 else 0
    return (f"| {size_mb:g} МБ | {algo} | {our_time:.2f} | {speed:.2f} | "
            f"{sys_cell} | {ratio_cell} | {'да' if ok else 'НЕТ'} |"), ok


def run_benchmark(sizes, algos):
    lines = [environment_line(), "",
             "| Размер | Алгоритм | cryptocore dgst, с | МБ/с | Системная утилита, с | Медленнее в, раз | Хэш верный |",
             "|---|---|---|---|---|---|---|"]
    all_ok = True
    with tempfile.TemporaryDirectory() as tmp:
        for size_mb in sizes:
            path = os.path.join(tmp, f"bench_{size_mb:g}.bin")
            make_random_file(path, int(size_mb * 1024 * 1024))
            for algo in algos:
                print(f"замер: {size_mb:g} МБ, {algo} ...", file=sys.stderr, flush=True)
                row, ok = bench_one(algo, path, size_mb)
                lines.append(row)
                all_ok = all_ok and ok
            os.remove(path)
    return lines, all_ok


def peak_memory_mb():
    """Пик памяти дочерних процессов (только Linux/macOS, на Windows модуля resource нет)."""
    try:
        import resource
    except ImportError:
        return None
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024


def run_large(size_mb, algo):
    """TEST-4: хэш файла больше 1 ГБ нашей утилитой против эталона."""
    size_bytes = int(size_mb * 1024 * 1024)
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "large.bin")
        print(f"создаю файл {size_mb:g} МиБ ...", file=sys.stderr, flush=True)
        make_random_file(path, size_bytes)

        expected = reference_hash(algo, path)
        print("считаю cryptocore dgst (на чистом Python это долго) ...", file=sys.stderr, flush=True)
        our_time, our_res = run_timed(our_command(algo, path))
        # память читаем сразу после нашего запуска, до запуска системной утилиты
        memory = peak_memory_mb()
        our_hash = our_res.stdout.split()[0] if our_res.returncode == 0 and our_res.stdout.split() else None

        sys_cmd = system_command(algo, path)
        sys_cell = "нет утилиты"
        sys_ok = True
        if sys_cmd:
            sys_name, cmd = sys_cmd
            sys_time, sys_res = run_timed(cmd)
            sys_ok = extract_hash(sys_res.stdout) == expected
            sys_cell = f"{sys_time:.2f} с ({sys_name})"

    ok = our_hash == expected and sys_ok
    lines = [
        environment_line(), "",
        "| Файл | Алгоритм | cryptocore dgst | МБ/с | Системная утилита | Пик памяти | Хэш совпал с эталоном |",
        "|---|---|---|---|---|---|---|",
        f"| {size_mb:g} МиБ ({size_bytes} байт) | {algo} | {our_time:.0f} с | "
        f"{size_mb / our_time:.2f} | {sys_cell} | "
        f"{f'{memory:.0f} МБ' if memory is not None else 'н/д (Windows)'} | {'да' if ok else 'НЕТ'} |",
    ]
    if our_hash:
        lines += ["", f"Хэш: `{our_hash}`"]
    return lines, ok


def main():
    parser = argparse.ArgumentParser(description="Замер скорости cryptocore dgst (TEST-4, TEST-6)")
    parser.add_argument("--sizes", nargs="+", type=float, default=[0.001, 0.1, 1, 10],
                        help="размеры файлов в МБ для замера скорости")
    parser.add_argument("--algorithms", nargs="+", choices=ALGORITHMS, default=ALGORITHMS)
    parser.add_argument("--large", action="store_true", help="TEST-4: файл больше 1 ГБ")
    parser.add_argument("--large-mb", type=float, default=1100, help="размер большого файла, МиБ")
    parser.add_argument("--large-algorithm", choices=ALGORITHMS, default="sha256")
    parser.add_argument("--output", help="сохранить результат ещё и в этот файл (UTF-8)")
    args = parser.parse_args()

    if args.large:
        lines, ok = run_large(args.large_mb, args.large_algorithm)
    else:
        lines, ok = run_benchmark(args.sizes, args.algorithms)

    text = "\n".join(lines)
    print(text)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
