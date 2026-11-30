"""Unit tests for FinGuard policy chunking, offline hybrid retrieval, and LangGraph compilation."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

from alembic.config import Config
from alembic.script import ScriptDirectory
import numpy as np
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from app.agent.graph import build_compliance_graph
from app.config import settings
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
