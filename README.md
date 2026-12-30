# FinGuard — Agentic AML, Risk & Regulatory Compliance Investigator

FinGuard is an industrial-grade FinTech compliance investigation system combining **PostgreSQL** (transactional ledger, CTE/window-function anomaly detection, ACID audit trails, and LangGraph checkpointing) with **Corrective RAG + Hybrid Search** (Qdrant dense vectors + BM25 + Cross-Encoder reranking) orchestrated by **LangGraph** and **FastAPI**.

## Architecture

1. **PostgreSQL (`db/schema.sql`, `db/anomaly_queries.sql`, `app/db/repository.py`)**:
   - Normalized 7-table schema (`customers`, `accounts`, `merchants`, `transactions`, `risk_alerts`, `compliance_cases`, `audit_trail`).
   - Monetary amounts stored as `BIGINT` minor units; partial & composite indexes for rolling-window triage.
   - Parameterized, read-only SQL investigation tools (24h velocity spike vs. 30-day baseline, 48h structuring/smurfing detection, cross-border & high-risk MCC checks).
   - Atomic `BEGIN ... COMMIT` case resolution with `SELECT ... FOR UPDATE` and immutable `audit_trail` logging.
2. **Hybrid RAG (`app/rag/ingest.py`, `app/rag/retriever.py`)**:
   - Markdown header splitting preserving regulatory clause boundaries (`AML-2.1`, `PSD2-ART-97`, `MCC-2.2`).
   - Local `FastEmbed` embeddings (`BAAI/bge-small-en-v1.5`) + Qdrant + BM25 + Reciprocal Rank Fusion + Cross-Encoder reranking (`Xenova/ms-marco-MiniLM-L-6-v2`).
3. **LangGraph Agent (`app/agent/graph.py`)**:
   - Cyclic Corrective RAG (grades retrieved clauses and rewrites queries up to 2x if insufficient).
   - Persists state in PostgreSQL via `AsyncPostgresSaver` and pauses with `interrupt_before=["commit_decision"]` for Human-in-the-Loop (HITL) officer approval.

## Quick Start

```bash
# 1. Configure environment (set POSTGRES_PASSWORD, DATABASE_URL, and OPENAI_API_KEY in .env)
cp .env.example .env

# 2. Start PostgreSQL & Qdrant (Docker, bound to 127.0.0.1 only)
docker compose up -d postgres qdrant

# 3. Create virtualenv & install dependencies
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"

# 4. Run PostgreSQL migrations, seed data & ingest policy docs into Qdrant
alembic upgrade head
python -m db.seed
python -m app.rag.ingest

# 5. Evaluate Hybrid Retrieval (54 golden cases: Recall@3, MRR@3, Recall@1)
python -m eval.run_ragas

# 6. Run FastAPI server
# On Windows (uses SelectorEventLoop required by psycopg v3):
python run_local.py
# On Linux / macOS:
uvicorn app.api.main:app --reload
```

## Retrieval Evaluation Results (n = 54)

Evaluated across 54 natural-language and structured FinTech compliance queries ([eval/golden_cases.json](eval/golden_cases.json)):

### Before (11 chunks, including document-heading chunks)

| Pipeline Variant | Recall@1 | Recall@3 | MRR@3 |
| :--- | :---: | :---: | :---: |
| Dense-Only (Qdrant) | 0.74 | 0.93 | 0.83 |
| Hybrid (Dense + BM25 RRF) | 0.80 | 0.98 | 0.89 |
| Hybrid + Cross-Encoder Reranker | 0.89 | 0.98 | 0.93 |

### After (8 clause-only chunks — skipping document-heading chunks in `app/rag/ingest.py`)

| Pipeline Variant | Recall@1 | Recall@3 | MRR@3 |
| :--- | :---: | :---: | :---: |
| Dense-Only (Qdrant) | 0.76 | 0.98 | 0.86 |
| Hybrid (Dense + BM25 RRF) | 0.83 | 0.98 | 0.90 |
| **Hybrid + Cross-Encoder Reranker** | **0.89** | **0.98** | **0.93** |
