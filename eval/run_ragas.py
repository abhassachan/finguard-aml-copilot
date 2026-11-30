"""Retrieval evaluation harness (Recall@K & MRR) for FinGuard Hybrid Policy RAG."""

from __future__ import annotations

from app.rag.ingest import ingest_policies
from app.rag.retriever import HybridPolicyRetriever

GOLDEN_CASES = [
    {
        "query": "Two debit transfers of £9,500 and £9,450 within 18 hours STRUCTURING_48H",
        "expected_clause": "AML-2.1",
    },
    {
        "query": "24h velocity spike 6x above 30-day baseline with IP country mismatch NG vs GB",
        "expected_clause": "PSD2-ART-97",
    },
    {
        "query": "TIER_1 customer spent £2,400 at gambling merchant MCC 7995",
        "expected_clause": "MCC-2.2",
    },
    {
        "query": "Receiving funds from 6 distinct counterparties and dispersing within 72 hours",
        "expected_clause": "AML-3.4",
    },
]


def evaluate_retrieval(top_k: int = 3) -> None:
    ingest_policies()
    retriever = HybridPolicyRetriever()

    hits = 0
    mrr_sum = 0.0

    for case in GOLDEN_CASES:
        results = retriever.search(case["query"], top_k=top_k)
        clause_ids = [r.clause_id for r in results]
        expected = case["expected_clause"]
        hit = expected in clause_ids
        if hit:
            hits += 1
            rank = clause_ids.index(expected) + 1
            mrr_sum += 1.0 / rank
        print(f"Query: {case['query'][:55]}... | Expected: {expected} | Got: {clause_ids} | Hit: {hit}")

    n = len(GOLDEN_CASES)
    print(f"\nRecall@{top_k}: {hits / n:.2f} | MRR@{top_k}: {mrr_sum / n:.2f}")


if __name__ == "__main__":
    evaluate_retrieval()
