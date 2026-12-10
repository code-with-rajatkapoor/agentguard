"""AgentGuard lint check — stdlib only, no installs.

Compiles every .py file in the project and reports syntax errors.
Run:  python scripts/lint.py
"""

from __future__ import annotations

import py_compile
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY_FILES = sorted(ROOT.glob("**/*.py"))

# Skip venv and caches
SKIP = {".venv", "__pycache__", ".git"}


def main() -> int:
    errors = 0
    for path in PY_FILES:
        parts = set(path.parts)
        if parts & SKIP:
            continue
        try:
            py_compile.compile(str(path), doraise=True)
            print(f"OK   {path.relative_to(ROOT)}")
        except py_compile.PyCompileError as exc:
            print(f"FAIL {path.relative_to(ROOT)}: {exc}")
            errors += 1

    if errors:
        print(f"\n{errors} file(s) failed to compile.")
        return 1
    print(f"\nAll {len(PY_FILES)} Python file(s) compile clean.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
