"""Unit tests for FinGuard policy chunking and LangGraph compilation."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from app.agent.graph import build_compliance_graph
from app.rag.ingest import load_policy_chunks


def test_policy_chunking_preserves_clause_ids() -> None:
    chunks = load_policy_chunks()
    clause_ids = {c["metadata"]["clause_id"] for c in chunks}
    assert "AML-2.1" in clause_ids
    assert "PSD2-ART-97" in clause_ids
    assert "MCC-2.2" in clause_ids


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
