"""Подключается через PYTHONPATH только при измерении покрытия: включает сбор в дочерних процессах."""
import os
import sys

_root = os.environ.get("CRYPTOCORE_COV_ROOT")
if _root:
    sys.path.insert(0, _root)
    try:
        from tests.tools.line_coverage import start_child_collection
        start_child_collection()
    except Exception:                  # сбор покрытия не должен ломать запускаемую программу
        pass
    finally:
        sys.path.remove(_root)
