"""Автоматическая часть ревизии безопасности (QA-1/QA-2) и проверка docstring (STR-4)."""
import ast
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def python_files():
    for package in ("src", "cryptocore"):
        for base, _dirs, files in os.walk(os.path.join(ROOT, package)):
            for name in files:
                if name.endswith(".py"):
                    yield os.path.join(base, name)


def parsed():
    for path in python_files():
        with open(path, encoding="utf-8") as f:
            text = f.read()
        yield os.path.relpath(path, ROOT), text, ast.parse(text)


class TestSecurityAudit(unittest.TestCase):
    def test_no_insecure_random_module(self):
        for name, _text, tree in parsed():
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    self.assertNotIn("random", [a.name for a in node.names], name)
                if isinstance(node, ast.ImportFrom):
                    self.assertNotEqual(node.module, "random", name)

    def test_no_hardcoded_key_material(self):
        pattern = re.compile(r"""['"][0-9a-fA-F]{32,}['"]""")
        for name, text, _tree in parsed():
            self.assertIsNone(pattern.search(text), f"длинный hex-литерал в {name}")

    def test_no_dangerous_calls(self):
        banned = {"eval", "exec", "system", "popen", "loads"}
        for name, _text, tree in parsed():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    called = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                    self.assertNotIn(called, banned, name)

    def test_tags_never_compared_with_equality(self):
        pattern = re.compile(r"\b(tag|mac|digest|expected)\w*\s*(==|!=)")
        for name, text, _tree in parsed():
            self.assertIsNone(pattern.search(text), f"сравнение секрета через == в {name}")

    def test_constant_time_compare_is_used(self):
        for name in ("src/modes/gcm.py", "src/aead/etm.py", "src/hash_cli.py"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                self.assertIn("compare_digest", f.read(), name)


class TestDocstrings(unittest.TestCase):
    def test_every_function_class_and_module_has_docstring(self):
        missing = []
        for name, _text, tree in parsed():
            if os.path.basename(name) != "__init__.py" and not ast.get_docstring(tree):
                missing.append(f"{name}: модуль")
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and not ast.get_docstring(node):
                    missing.append(f"{name}:{node.lineno} {node.name}")
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
