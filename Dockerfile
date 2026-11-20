FROM node:24-bookworm-slim AS dashboard
WORKDIR /build
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

# Z3 5.1.0.0 Linux ARM64 wheels require glibc >= 2.38.
FROM python:3.12-slim-trixie
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CSX_DATA_DIR=/data CSX_FRONTEND_DIST=/app/frontend/dist
WORKDIR /app
COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock && useradd --uid 10001 --create-home sentinel && mkdir /data && chown sentinel:sentinel /data
COPY backend/ ./backend/
COPY alembic.ini ./
COPY scripts/workspace_backup.py scripts/recover_workspace_owner.py ./scripts/
COPY --from=dashboard /build/dist ./frontend/dist/
USER sentinel
EXPOSE 8020
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8020/api/health', timeout=3)"
CMD ["python", "-m", "uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8020", "--no-server-header"]
