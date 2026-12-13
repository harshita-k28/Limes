# Task runner (https://github.com/casey/just). On Windows without `just`,
# use: uv run python scripts/check.py

set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

default: check

# ruff + mypy (strict) + pytest
check:
    uv run python scripts/check.py

lint:
    uv run ruff check src tests bench scripts

typecheck:
    uv run mypy

test:
    uv run pytest

bench:
    uv run python bench/runner.py

# Arena backend on 127.0.0.1:33572 (serves frontend/dist if built)
arena:
    uv run limes arena

# Vite dev UI on 61878 (proxies /api to the arena)
arena-ui:
    cd frontend; npm run dev

ui-check:
    cd frontend; npm run build

proxy:
    uv run limes proxy
