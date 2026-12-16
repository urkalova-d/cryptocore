"""Все ```python блоки из docs/API.md выполняются: документация не расходится с кодом."""
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = ["docs/API.md", "docs/USERGUIDE.md", "docs/DEVELOPMENT.md"]
BLOCK = re.compile(r"```python\n(.*?)```", re.S)


def blocks(relative):
    path = os.path.join(ROOT, relative)
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return BLOCK.findall(f.read())


class TestDocsExamples(unittest.TestCase):
    def test_api_has_examples_for_every_module(self):
        found = blocks("docs/API.md")
        self.assertGreaterEqual(len(found), 12)
        for module in ("aes", "modes", "hash", "mac", "kdf", "csprng"):
            self.assertTrue(any(f"cryptocore.{module}" in b for b in found), module)

    def test_python_examples_run(self):
        for doc in DOCS:
            for i, code in enumerate(blocks(doc), 1):
                with self.subTest(doc=doc, block=i):
                    exec(compile(code, f"{doc}#{i}", "exec"), {"__name__": "doc_example"})

    def test_example_scripts_run(self):
        folder = os.path.join(ROOT, "docs", "examples")
        scripts = sorted(f for f in os.listdir(folder) if f.endswith(".py"))
        self.assertGreaterEqual(len(scripts), 3)
        for name in scripts:
            with self.subTest(script=name):
                r = subprocess.run([sys.executable, os.path.join(folder, name)],
                                   capture_output=True, text=True, cwd=ROOT)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_userguide_command_sequence(self):
        """Сценарий из USERGUIDE: все режимы, AAD текстом, неверная AAD."""
        import tempfile
        key = "00112233445566778899aabbccddeeff"

        def cc(*args):
            return subprocess.run([sys.executable, "-m", "src.main", *args],
                                  capture_output=True, text=True, cwd=ROOT)

        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "hello.txt")
            with open(src, "wb") as f:
                f.write(b"Hello, CryptoCore\n")
            for mode in ("ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "etm"):
                enc, dec = os.path.join(tmp, mode), os.path.join(tmp, mode + ".txt")
                self.assertEqual(cc("--algorithm", "aes", "--mode", mode, "--encrypt", "--key", key,
                                    "--input", src, "--output", enc).returncode, 0)
                self.assertEqual(cc("--algorithm", "aes", "--mode", mode, "--decrypt", "--key", key,
                                    "--input", enc, "--output", dec).returncode, 0)
                with open(dec, "rb") as f:
                    self.assertEqual(f.read(), b"Hello, CryptoCore\n")
            gcm = os.path.join(tmp, "gcm")
            self.assertEqual(cc("--algorithm", "aes", "--mode", "gcm", "--encrypt", "--key", key,
                                "--input", src, "--output", gcm + "2", "--aad",
                                "database_version_3.2").returncode, 0)
            ok = cc("--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", key, "--input", gcm + "2",
                    "--output", os.path.join(tmp, "ok"), "--aad-text", "database_version_3.2")
            self.assertEqual(ok.returncode, 0)
            self.assertIn("[SUCCESS] Decryption completed successfully", ok.stdout)
            bad = cc("--algorithm", "aes", "--mode", "gcm", "--decrypt", "--key", key, "--input", gcm + "2",
                     "--output", os.path.join(tmp, "bad"), "--aad", "wrongaad123")
            self.assertEqual(bad.returncode, 1)
            self.assertIn("[ERROR] Authentication failed", bad.stdout + bad.stderr)
            self.assertFalse(os.path.exists(os.path.join(tmp, "bad")))
            aes256 = cc("--algorithm", "aes", "--mode", "cbc", "--encrypt", "--key", "00" * 32,
                        "--input", src, "--output", os.path.join(tmp, "x"))
            self.assertNotEqual(aes256.returncode, 0)

    def test_api_documents_all_public_names(self):
        import importlib
        with open(os.path.join(ROOT, "docs", "API.md"), encoding="utf-8") as f:
            text = f.read()
        for name in ("aes", "modes", "hash", "mac", "kdf", "csprng"):
            module = importlib.import_module(f"cryptocore.{name}")
            for item in module.__all__:
                if item.isupper():
                    continue                       # константы
                with self.subTest(module=name, item=item):
                    self.assertIn(item, text)


if __name__ == "__main__":
    unittest.main()
