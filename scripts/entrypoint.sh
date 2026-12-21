#!/usr/bin/env sh
set -e

echo "Running Alembic PostgreSQL migrations..."
alembic upgrade head

echo "Ingesting regulatory policy clauses into Qdrant..."
python -m app.rag.ingest

if [ "${SEED_ON_START:-false}" = "true" ]; then
  echo "Seeding sample FinTech transactions and compliance cases..."
  python -m db.seed
fi

echo "Starting FinGuard FastAPI server..."
exec uvicorn app.api.main:app --host 0.0.0.0 --port 8000
