"""Retrieval ablation benchmark (Dense vs. Hybrid vs. Hybrid+Reranker) and optional RAGAS LLM eval."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from app.config import settings
from app.rag.ingest import get_qdrant_client, ingest_policies
from app.rag.retriever import HybridPolicyRetriever

GOLDEN_CASES = json.loads(
    Path(__file__).with_name("golden_cases.json").read_text(encoding="utf-8")
)


@dataclass
class AblationResult:
    name: str
    recall_at_k: float
    mrr_at_k: float
    recall_at_1: float
    misses: list[str]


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
        top1 = 0
        misses: list[str] = []
        for case in GOLDEN_CASES:
            retrieved = retriever.search(
                case["query"],
                top_k=top_k,
                use_bm25=use_bm25,
                use_reranker=use_reranker,
            )
            clause_ids = [r.clause_id for r in retrieved]
            if clause_ids[:1] == [case["expected_clause"]]:
                top1 += 1
            else:
                misses.append(f'{case["expected_clause"]} <- {case["query"]} -> {clause_ids}')
            if case["expected_clause"] in clause_ids:
                hits += 1
                mrr_sum += 1.0 / (clause_ids.index(case["expected_clause"]) + 1)
        results.append(AblationResult(label, hits / n, mrr_sum / n, top1 / n, misses))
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

        for r in ablation:
            print(f"\n{r.name}: n={len(GOLDEN_CASES)}, Recall@1={r.recall_at_1:.2f}")
            for miss in r.misses:
                print("  MISS", miss)

        maybe_run_ragas(retriever)
    finally:
        client.close()


if __name__ == "__main__":
    evaluate_retrieval()
