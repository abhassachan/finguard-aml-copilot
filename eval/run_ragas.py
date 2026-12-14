"""Retrieval ablation benchmark (Dense vs. Hybrid vs. Hybrid+Reranker) and optional RAGAS LLM eval."""

from __future__ import annotations

from dataclasses import dataclass

from app.config import settings
from app.rag.ingest import get_qdrant_client, ingest_policies
from app.rag.retriever import HybridPolicyRetriever

GOLDEN_CASES = [
    {
        "query": "Two debit transfers of £9,500 and £9,450 within 18 hours STRUCTURING_48H",
        "expected_clause": "AML-2.1",
        "reference": "Escalate to ESCALATE_SAR under POCA Section 330 and FREEZE_ACCOUNT if 48h sum exceeds £18,000.",
    },
    {
        "query": "24h velocity spike 6x above 30-day baseline with IP country mismatch NG vs GB",
        "expected_clause": "PSD2-ART-97",
        "reference": "Treat high-value >= £2,000 IP mismatch with velocity_spike_ratio >= 2.5 as potential ATO and FREEZE_ACCOUNT.",
    },
    {
        "query": "TIER_1 customer spent £2,400 at gambling merchant MCC 7995",
        "expected_clause": "MCC-2.2",
        "reference": "TIER_1 customers are prohibited from >£500 high-risk MCC spend in 7 days; FREEZE_ACCOUNT if single tx > £2,000.",
    },
    {
        "query": "Receiving funds from 6 distinct counterparties and dispersing within 72 hours",
        "expected_clause": "AML-3.4",
        "reference": "Rapid fan-in from >=5 counterparties with 72h dispersion requires FREEZE_ACCOUNT and ESCALATE_SAR.",
    },
    {
        "query": "24h outbound debit volume 3.5x above 30-day average exceeding £2,500 no secondary risk",
        "expected_clause": "AML-1.1",
        "reference": "Velocity spike between 3.0x and 5.0x with no secondary risk factors recommends MONITOR.",
    },
    {
        "query": "TIER_3 corporate customer pre-registered travel corridor velocity_spike_ratio 2.8",
        "expected_clause": "PSD2-EX-12",
        "reference": "TIER_3 customers with pre-registered travel corridors and velocity < 4.0x recommend MONITOR instead of freeze.",
    },
]


@dataclass
class AblationResult:
    name: str
    recall_at_k: float
    mrr_at_k: float


def run_ablation(retriever: HybridPolicyRetriever, top_k: int = 3) -> list[AblationResult]:
    modes = [
        ("Dense-Only (Qdrant)", False, False),
        ("Hybrid (Dense + BM25 RRF)", True, False),
        ("Hybrid + Cross-Encoder Reranker", True, True),
    ]
    results: list[AblationResult] = []
    n = len(GOLDEN_CASES)

    for label, use_bm25, use_reranker in modes:
        hits = 0
        mrr_sum = 0.0
        for case in GOLDEN_CASES:
            retrieved = retriever.search(
                case["query"],
                top_k=top_k,
                use_bm25=use_bm25,
                use_reranker=use_reranker,
            )
            clause_ids = [r.clause_id for r in retrieved]
            if case["expected_clause"] in clause_ids:
                hits += 1
                mrr_sum += 1.0 / (clause_ids.index(case["expected_clause"]) + 1)
        results.append(AblationResult(label, hits / n, mrr_sum / n))
    return results


def maybe_run_ragas(retriever: HybridPolicyRetriever) -> None:
    if not settings.openai_api_key or settings.openai_api_key.startswith("sk-your"):
        print("\n[RAGAS LLM Eval] Skipped (set OPENAI_API_KEY in .env to run faithfulness/precision).")
        return

    from datasets import Dataset
    from langchain_openai import ChatOpenAI
    from ragas import evaluate
    from ragas.metrics import context_precision, faithfulness

    llm = ChatOpenAI(
        model=settings.llm_model,
        api_key=settings.openai_api_key,
        base_url=settings.openai_base_url,
        temperature=0.0,
    )
    rows = []
    for case in GOLDEN_CASES:
        clauses = retriever.search(case["query"], top_k=3)
        contexts = [c.text for c in clauses]
        answer = llm.invoke(
            f"Answer concisely using only the policy clauses:\n{contexts}\n\nQuery: {case['query']}"
        ).content
        rows.append(
            {
                "question": case["query"],
                "answer": str(answer),
                "contexts": contexts,
                "ground_truth": case["reference"],
            }
        )

    scores = evaluate(Dataset.from_list(rows), metrics=[faithfulness, context_precision], llm=llm)
    print(f"\n[RAGAS LLM Eval] {scores}")


def evaluate_retrieval(top_k: int = 3) -> None:
    client = get_qdrant_client()
    try:
        ingest_policies(client=client)
        retriever = HybridPolicyRetriever(client=client)
        ablation = run_ablation(retriever, top_k=top_k)

        print(f"{'Pipeline Variant':<35} | {'Recall@' + str(top_k):<10} | {'MRR@' + str(top_k):<8}")
        print("-" * 60)
        for r in ablation:
            print(f"{r.name:<35} | {r.recall_at_k:<10.2f} | {r.mrr_at_k:<8.2f}")

        maybe_run_ragas(retriever)
    finally:
        client.close()


if __name__ == "__main__":
    evaluate_retrieval()
