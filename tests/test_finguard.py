"""Unit tests for FinGuard policy chunking, offline hybrid retrieval, and LangGraph compilation."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock
from uuid import UUID

from alembic.config import Config
from alembic.script import ScriptDirectory
import numpy as np
from pydantic import ValidationError
import pytest
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from app.agent.graph import build_compliance_graph
from app.api.main import STATIC_INDEX, app, dashboard, health, health_ready, stream_investigation
from app.config import Settings, settings
from app.rag.ingest import load_policy_chunks
from app.rag.retriever import HybridPolicyRetriever


class _FakeEmbedder:
    def embed(self, texts: list[str]):
        for _ in texts:
            yield np.array([1.0, 0.0, 0.0, 0.0], dtype=np.float32)


class _FakeReranker:
    def rerank(self, query: str, documents: list[str]):
        q_terms = set(query.lower().split())
        for doc in documents:
            overlap = sum(1 for t in q_terms if t in doc.lower())
            yield float(overlap)


def test_policy_chunking_preserves_clause_ids() -> None:
    chunks = load_policy_chunks()
    clause_ids = {c["metadata"]["clause_id"] for c in chunks}
    assert "AML-2.1" in clause_ids
    assert "PSD2-ART-97" in clause_ids
    assert "MCC-2.2" in clause_ids


def test_hybrid_retriever_offline_with_in_memory_qdrant() -> None:
    chunks = load_policy_chunks()
    client = QdrantClient(":memory:")
    client.create_collection(
        collection_name=settings.qdrant_collection,
        vectors_config=VectorParams(size=4, distance=Distance.COSINE),
    )
    client.upsert(
        collection_name=settings.qdrant_collection,
        points=[
            PointStruct(
                id=c["id"],
                vector=[1.0, 0.0, 0.0, 0.0],
                payload={"text": c["text"], **c["metadata"]},
            )
            for c in chunks
        ],
    )

    retriever = HybridPolicyRetriever(
        client=client,
        embedder=_FakeEmbedder(),
        reranker=_FakeReranker(),
    )
    hits = retriever.search("structuring smurfing 48-hour threshold", top_k=2)
    assert len(hits) == 2
    assert any(h.clause_id == "AML-2.1" for h in hits)

    dense_only = retriever.search(
        "structuring smurfing 48-hour threshold",
        top_k=2,
        use_bm25=False,
        use_reranker=False,
    )
    assert len(dense_only) == 2


def test_langgraph_compiles_with_hitl_interrupt() -> None:
    mock_repo = MagicMock()
    mock_repo.get_alert_context = AsyncMock(return_value=None)
    mock_retriever = MagicMock()

    graph = build_compliance_graph(repo=mock_repo, retriever=mock_retriever)
    node_names = set(graph.get_graph().nodes.keys())
    assert {
        "triage_alert",
        "gather_sql_evidence",
        "retrieve_policies",
        "grade_policies",
        "rewrite_query",
        "synthesize_verdict",
        "commit_decision",
    }.issubset(node_names)


def test_alembic_initial_migration_head() -> None:
    cfg = Config("alembic.ini")
    script = ScriptDirectory.from_config(cfg)
    assert script.get_current_head() == "0001_initial"


@pytest.mark.asyncio
async def test_dashboard_and_sse_stream_endpoint() -> None:
    mock_repo = MagicMock()
    mock_repo.get_alert_context = AsyncMock(
        return_value={"alert_id": "99999999-9999-9999-9999-999999999991", "langgraph_thread_id": "thread-1"}
    )

    async def fake_astream(*args, **kwargs):
        yield {"triage_alert": {"case_id": "77777777-7777-7777-7777-777777777771"}}
        yield {"synthesize_verdict": {"verdict": {"recommended_decision": "ESCALATE_SAR"}}}

    mock_graph = MagicMock()
    mock_graph.astream = fake_astream

    app.state.repo = mock_repo
    app.state.graph = mock_graph

    assert await health() == {"status": "ok"}

    dash_resp = await dashboard()
    assert dash_resp.path == STATIC_INDEX
    assert "FinGuard AML" in STATIC_INDEX.read_text(encoding="utf-8")

    sse_resp = await stream_investigation(UUID("99999999-9999-9999-9999-999999999991"))
    assert sse_resp.media_type == "text/event-stream"
    chunks = [chunk async for chunk in sse_resp.body_iterator]
    body = "".join(c.decode() if isinstance(c, bytes) else c for c in chunks)
    assert '"node": "triage_alert"' in body
    assert '"node": "__interrupt__"' in body


@pytest.mark.asyncio
async def test_health_ready_endpoint() -> None:
    mock_conn = MagicMock()
    mock_conn.fetchval = AsyncMock(return_value=1)

    acquire_cm = MagicMock()
    acquire_cm.__aenter__ = AsyncMock(return_value=mock_conn)
    acquire_cm.__aexit__ = AsyncMock(return_value=False)

    mock_repo = MagicMock()
    mock_repo.pool.acquire.return_value = acquire_cm

    mock_retriever = MagicMock()
    mock_retriever._client.get_collections.return_value = []

    app.state.repo = mock_repo
    app.state.retriever = mock_retriever

    assert await health_ready() == {"status": "ready", "postgres": "ok", "qdrant": "ok"}


def test_settings_requires_database_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(ValidationError, match="DATABASE_URL is required"):
        Settings(_env_file=None)

    monkeypatch.setenv("DATABASE_URL", "   ")
    with pytest.raises(ValidationError, match="DATABASE_URL is required"):
        Settings(_env_file=None)
