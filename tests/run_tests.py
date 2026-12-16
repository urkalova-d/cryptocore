"""Единая точка запуска всех тестов CryptoCore (TEST-8).

    python tests/run_tests.py                  # unit + vectors + integration
    python tests/run_tests.py --suite unit     # только один набор
    python tests/run_tests.py -v               # подробный вывод
    python tests/run_tests.py --coverage       # построчное покрытие src/ и cryptocore/
    python tests/run_tests.py --bench          # плюс короткие бенчмарки
    python tests/run_tests.py -k pbkdf2        # только тесты, в имени которых есть подстрока

Тесты бывают двух видов: классы unittest.TestCase и простые функции test_*
в модуле (ранние спринты). Загрузчик ниже собирает оба вида в один запуск.
Код возврата 0 - всё прошло, 1 - есть ошибки или покрытие ниже порога.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SUITES = ["unit", "vectors", "integration"]


class MixedLoader(unittest.TestLoader):
    """Загрузчик: кроме TestCase-классов подхватывает функции test_* уровня модуля."""

    def loadTestsFromModule(self, module, *args, **kwargs):
        suite = super().loadTestsFromModule(module, *args, **kwargs)
        for name in sorted(dir(module)):
            func = getattr(module, name)
            if (name.startswith("test_") and callable(func) and not isinstance(func, type)
                    and getattr(func, "__module__", None) == module.__name__):
                suite.addTest(unittest.FunctionTestCase(func, description=f"{module.__name__}.{name}"))
        return suite


def filter_suite(suite, substring):
    """Оставить тесты, в идентификаторе которых есть подстрока."""
    result = unittest.TestSuite()
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            result.addTests(filter_suite(item, substring))
        elif substring in item.id() or substring in str(item):
            result.addTest(item)
    return result


def run_suite(name, verbosity, failfast, substring):
    """Запустить один набор; вернуть (результат, секунды)."""
    loader = MixedLoader()
    suite = loader.discover(os.path.join(ROOT, "tests", name), pattern="test_*.py",
                            top_level_dir=ROOT)
    if substring:
        suite = filter_suite(suite, substring)
    started = time.perf_counter()
    result = unittest.TextTestRunner(verbosity=verbosity, failfast=failfast).run(suite)
    return result, time.perf_counter() - started


def run_benchmarks():
    """Короткие бенчмарки (TEST-5): AES, хэши, PBKDF2 с малым числом итераций."""
    print("\n=== Бенчмарки (укороченный прогон) ===")
    code = 0
    for module, extra in (("tests.benchmarks.benchmark_aes", []),
                          ("tests.benchmarks.benchmark_hash", ["--sizes", "0.1", "1"]),
                          ("tests.benchmarks.benchmark_pbkdf2", ["--iterations", "1000"])):
        code |= subprocess.call([sys.executable, "-m", module, *extra], cwd=ROOT)
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(description="Запуск всех тестов CryptoCore")
    parser.add_argument("--suite", choices=SUITES + ["all"], default="all")
    parser.add_argument("-v", "--verbose", action="store_true", help="подробный вывод")
    parser.add_argument("-f", "--failfast", action="store_true", help="остановиться на первой ошибке")
    parser.add_argument("-k", dest="substring", default=None, help="фильтр по подстроке имени")
    parser.add_argument("--coverage", action="store_true", help="измерить построчное покрытие")
    parser.add_argument("--min-coverage", type=float, default=90.0,
                        help="порог покрытия в процентах (по умолчанию 90)")
    parser.add_argument("--bench", action="store_true", help="после тестов запустить бенчмарки")
    args = parser.parse_args(argv)

    os.chdir(ROOT)                     # CLI-тесты вызывают "python -m src.main" из корня проекта
    sys.path.insert(0, ROOT)
    env_path = os.environ.get("PYTHONPATH")
    os.environ["PYTHONPATH"] = ROOT + (os.pathsep + env_path if env_path else "")

    collector = cov_dir = None
    if args.coverage:
        from tests.tools import line_coverage
        cov_dir = tempfile.mkdtemp(prefix="cryptocore_cov_")
        os.environ[line_coverage.ENV_DIR] = cov_dir
        os.environ[line_coverage.ENV_ROOT] = ROOT
        # sitecustomize включает сбор в дочерних процессах (CLI-тесты)
        os.environ["PYTHONPATH"] = (os.path.join(ROOT, "tests", "tools", "cov")
                                    + os.pathsep + os.environ["PYTHONPATH"])
        collector = line_coverage.Collector(ROOT)
        collector.start()              # до импорта src/, иначе строки уровня модуля не учтутся

    names = SUITES if args.suite == "all" else [args.suite]
    summary, failed = [], False
    for name in names:
        print(f"\n=== Набор: {name} ===")
        result, seconds = run_suite(name, 2 if args.verbose else 1, args.failfast, args.substring)
        bad = len(result.failures) + len(result.errors)
        failed |= bad > 0
        summary.append((name, result.testsRun, bad, len(result.skipped), seconds))

    print("\n=== Итог ===")
    print(f"{'Набор':<13}{'Тестов':>8}{'Ошибок':>8}{'Пропущено':>11}{'Время, с':>10}")
    for name, run, bad, skipped, seconds in summary:
        print(f"{name:<13}{run:>8}{bad:>8}{skipped:>11}{seconds:>10.1f}")
    print(f"{'ВСЕГО':<13}{sum(s[1] for s in summary):>8}{sum(s[2] for s in summary):>8}"
          f"{sum(s[3] for s in summary):>11}{sum(s[4] for s in summary):>10.1f}")

    if collector:
        collector.stop()
        merged = line_coverage.merge(collector, cov_dir)
        text, percent = line_coverage.report(ROOT, merged)
        shutil.rmtree(cov_dir, ignore_errors=True)
        print("\n=== Построчное покрытие (src/, cryptocore/) ===")
        print(text)
        if percent < args.min_coverage:
            print(f"\nПокрытие {percent:.1f}% ниже порога {args.min_coverage:.0f}%")
            failed = True

    if args.bench:
        failed |= run_benchmarks() != 0

    print("\nРЕЗУЛЬТАТ:", "ЕСТЬ ОШИБКИ" if failed else "ВСЕ ТЕСТЫ ПРОШЛИ")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
