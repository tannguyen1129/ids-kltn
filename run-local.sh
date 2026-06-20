#!/usr/bin/env bash
# Khởi chạy IDS API + dashboard ngay trong thư mục repo (không dùng /opt/ids-lab).
set -a; source "$(dirname "$0")/.env"; set +a
cd "$(dirname "$0")"
exec .venv/bin/uvicorn ids_lab.api.app:app --host "${IDS_API_HOST}" --port "${IDS_API_PORT}"
