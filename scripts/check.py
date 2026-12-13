"""Cross-platform quality gate: ruff, mypy (strict), pytest.

    uv run python scripts/check.py           # all gates
    uv run python scripts/check.py --bench   # also run the benchmark

Exits non-zero if any gate fails. Works on Windows without `just`.
"""

from __future__ import annotations

import subprocess
import sys

GATES: list[tuple[str, list[str]]] = [
    (
        "ruff",
        [sys.executable, "-m", "ruff", "check", "src", "tests", "bench", "scripts"],
    ),
    ("mypy", [sys.executable, "-m", "mypy"]),
    ("pytest", [sys.executable, "-m", "pytest"]),
]


def main() -> int:
    gates = list(GATES)
    if "--bench" in sys.argv:
        gates.append(("bench", [sys.executable, "bench/runner.py"]))
    failed: list[str] = []
    for name, cmd in gates:
        print(f"==> {name}", flush=True)
        if subprocess.run(cmd, check=False).returncode != 0:  # noqa: S603
            failed.append(name)
    if failed:
        print(f"FAILED: {', '.join(failed)}")
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
