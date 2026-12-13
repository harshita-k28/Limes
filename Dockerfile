# --- stage 1: build the arena UI ------------------------------------------
FROM node:22-alpine AS ui
WORKDIR /ui
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# --- stage 2: install the Python package with locked dependencies --------
FROM python:3.12-slim AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PIP_DISABLE_PIP_VERSION_CHECK=1
RUN pip install --no-cache-dir uv==0.13.15
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

# --- stage 3: minimal runtime ----------------------------------------------
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/app/.venv/bin:$PATH \
    LIMES_FRONTEND_DIST=/app/frontend/dist \
    LIMES_BYPASS_PATH=/var/lib/limes/bypass.jsonl
RUN useradd --system --uid 10001 --no-create-home arena \
 && mkdir -p /var/lib/limes \
 && chown 10001:10001 /var/lib/limes
WORKDIR /app
COPY --from=build /app/.venv /app/.venv
COPY --from=ui /ui/dist /app/frontend/dist
USER 10001
EXPOSE 33572
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:33572/api/levels', timeout=2)"]
CMD ["limes", "arena", "--host", "0.0.0.0", "--port", "33572"]
