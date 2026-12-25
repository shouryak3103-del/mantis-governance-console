#!/usr/bin/env bash
# Start MANTIS. Loads .env, then serves the API and UI on PORT (default 8000).
# Uses ./.venv when present so the install survives container restarts.
set -euo pipefail

cd "$(dirname "$0")"

# An explicit PORT from the caller wins over .env, so one checkout can serve
# more than one port (supervise.sh serves 12000 and 12001).
PORT_OVERRIDE="${PORT:-}"

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

[ -n "$PORT_OVERRIDE" ] && PORT="$PORT_OVERRIDE"

PY=python3
if [ -x .venv/bin/python ]; then
  PY=.venv/bin/python
fi

if ! "$PY" -c "import uvicorn" >/dev/null 2>&1; then
  echo "error: dependencies are missing for $PY. Run: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt" >&2
  exit 1
fi

if [ -z "${GEMINI_API_KEY:-}" ] && [ -z "${OPENROUTER_API_KEY:-}" ] && [ -z "${GROQ_API_KEY:-}" ]; then
  echo "warning: no provider keys found. Set OPENROUTER_API_KEY, GROQ_API_KEY and/or GEMINI_API_KEY in .env" >&2
fi

PORT="${PORT:-8000}"
exec "$PY" -m uvicorn app.main:app --host 0.0.0.0 --port "$PORT" --timeout-keep-alive 75
