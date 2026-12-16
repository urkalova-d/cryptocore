"""Измерение построчного покрытия средствами стандартной библиотеки.

Пакет coverage не требуется. Принцип:
  * "исполняемые" строки берутся из байткода (co_lines) всех функций и классов файла;
  * выполненные строки собирает sys.monitoring (Python 3.12+, событие LINE с
    отключением уже увиденных мест - почти без замедления) или sys.settrace;
  * CLI-тесты запускают дочерние процессы Python: им передаётся каталог в
    переменной окружения CRYPTOCORE_COV_DIR, а tests/tools/cov/sitecustomize.py
    включает сбор и при выходе пишет JSON; runner объединяет файлы;
  * строки с комментарием "# pragma: no cover" (вместе с телом блока, если
    комментарий стоит на заголовке) и блоки `if __name__ == "__main__":` не считаются.

Покрытие именно построчное (не ветвей) - так и указывается в отчётах.
"""
import ast
import atexit
import json
import os
import sys
import threading

ENV_DIR = "CRYPTOCORE_COV_DIR"
ENV_ROOT = "CRYPTOCORE_COV_ROOT"
PRAGMA = "pragma: no cover"
MEASURED_DIRS = ("src", "cryptocore")


def measured_files(root):
    """Абсолютные пути всех .py файлов измеряемых пакетов."""
    result = []
    for name in MEASURED_DIRS:
        for base, _dirs, files in os.walk(os.path.join(root, name)):
            if "__pycache__" in base:
                continue
            result += [os.path.join(base, f) for f in files if f.endswith(".py")]
    return sorted(os.path.abspath(p) for p in result)


def _code_lines(code, acc):
    """Собрать номера строк, на которых байткод может породить событие LINE."""
    for _start, _end, line in code.co_lines():
        if line:
            acc.add(line)
    for const in code.co_consts:
        if hasattr(const, "co_lines"):
            _code_lines(const, acc)


def _excluded_lines(source, tree):
    """Строки, исключённые из подсчёта: pragma и блок __main__."""
    lines = source.split("\n")
    excluded = set()
    for node in ast.walk(tree):
        if not hasattr(node, "lineno"):
            continue
        end = getattr(node, "end_lineno", node.lineno)
        if PRAGMA in lines[node.lineno - 1] and isinstance(node, ast.stmt):
            excluded.update(range(node.lineno, end + 1))
        if (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__"):
            excluded.update(range(node.lineno, end + 1))
    for i, text in enumerate(lines, 1):
        if PRAGMA in text:
            excluded.add(i)
    return excluded


def executable_lines(path):
    """Множество строк файла, которые учитываются в покрытии."""
    with open(path, encoding="utf-8") as f:
        source = f.read()
    tree = ast.parse(source)
    acc = set()
    _code_lines(compile(source, path, "exec"), acc)
    return acc - _excluded_lines(source, tree)


class Collector:
    """Сбор выполненных строк в текущем процессе."""

    def __init__(self, root):
        self.root = os.path.abspath(root)
        self.wanted = set(measured_files(self.root))
        self.hits = {p: set() for p in self.wanted}
        self._names = {}
        self._mon = None

    def _resolve(self, filename):
        path = self._names.get(filename)
        if path is None:
            path = os.path.abspath(filename)
            self._names[filename] = path
        return path

    def start(self):
        if hasattr(sys, "monitoring"):
            mon = sys.monitoring
            tool = mon.COVERAGE_ID
            mon.use_tool_id(tool, "cryptocore-coverage")

            def on_line(code, line):
                path = self._resolve(code.co_filename)
                hit = self.hits.get(path)
                if hit is not None:
                    hit.add(line)
                return mon.DISABLE          # это место больше не нужно отслеживать

            mon.register_callback(tool, mon.events.LINE, on_line)
            mon.set_events(tool, mon.events.LINE)
            self._mon = (mon, tool)
        else:                                # pragma: no cover  (Python < 3.12)
            def tracer(frame, event, arg):
                path = self._resolve(frame.f_code.co_filename)
                if path not in self.hits:
                    return None
                if event == "line":
                    self.hits[path].add(frame.f_lineno)
                return tracer
            sys.settrace(tracer)
            threading.settrace(tracer)

    def stop(self):
        if self._mon:
            mon, tool = self._mon
            mon.set_events(tool, 0)
            mon.register_callback(tool, mon.events.LINE, None)
            mon.free_tool_id(tool)
            self._mon = None
        else:                                # pragma: no cover
            sys.settrace(None)
            threading.settrace(None)

    def dump(self, directory):
        """Записать собранное в JSON (по одному файлу на процесс)."""
        data = {p: sorted(h) for p, h in self.hits.items() if h}
        name = os.path.join(directory, f"cov.{os.getpid()}.{id(self)}.json")
        with open(name, "w", encoding="utf-8") as f:
            json.dump(data, f)


def start_child_collection():
    """Вызывается из sitecustomize в дочерних процессах Python."""
    directory = os.environ.get(ENV_DIR)
    root = os.environ.get(ENV_ROOT)
    if not directory or not root:
        return
    collector = Collector(root)
    collector.start()
    atexit.register(lambda: (collector.stop(), collector.dump(directory)))


def merge(collector, directory):
    """Объединить данные текущего процесса и всех дочерних JSON-файлов."""
    merged = {p: set(h) for p, h in collector.hits.items()}
    for name in os.listdir(directory):
        if name.startswith("cov.") and name.endswith(".json"):
            with open(os.path.join(directory, name), encoding="utf-8") as f:
                for path, lines in json.load(f).items():
                    merged.setdefault(path, set()).update(lines)
    return merged


def _ranges(numbers):
    """[1,2,3,7] -> '1-3, 7' для компактного списка непокрытых строк."""
    out, start, prev = [], None, None
    for n in sorted(numbers):
        if start is None:
            start = prev = n
        elif n == prev + 1:
            prev = n
        else:
            out.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = n
    if start is not None:
        out.append(f"{start}-{prev}" if start != prev else str(start))
    return ", ".join(out)


def report(root, merged):
    """Вернуть (текст отчёта, общий процент)."""
    root = os.path.abspath(root)
    rows, total, covered = [], 0, 0
    for path in measured_files(root):
        lines = executable_lines(path)
        if not lines:
            continue
        got = lines & merged.get(path, set())
        total += len(lines)
        covered += len(got)
        rows.append((os.path.relpath(path, root).replace("\\", "/"), len(lines), len(got),
                     _ranges(lines - got)))
    width = max(len(r[0]) for r in rows)
    out = [f"{'Файл':<{width}}  Строк  Покрыто    %  Не покрыты"]
    for name, n, c, miss in rows:
        out.append(f"{name:<{width}}  {n:5d}  {c:6d}  {100 * c / n:3.0f}  {miss}")
    percent = 100 * covered / total if total else 100.0
    out.append(f"{'ИТОГО':<{width}}  {total:5d}  {covered:6d}  {percent:3.0f}")
    return "\n".join(out), percent
