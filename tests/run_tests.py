"""Roda os testes sem precisar instalar o pytest.

Uso: python3 tests/run_tests.py
Se você tiver o pytest instalado, `python3 -m pytest tests/` também funciona.
"""

import sys
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_log_sentinel  # noqa: E402


def main() -> int:
    tests = [
        (name, getattr(test_log_sentinel, name))
        for name in dir(test_log_sentinel)
        if name.startswith("test_") and callable(getattr(test_log_sentinel, name))
    ]
    failures = 0
    for name, test in sorted(tests):
        try:
            test()
        except Exception:
            failures += 1
            print(f"FALHOU  {name}")
            traceback.print_exc()
        else:
            print(f"ok      {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} testes passaram.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
