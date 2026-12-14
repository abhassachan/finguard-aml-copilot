"""Hybrid Policy Retriever: Qdrant Dense Search + BM25 Sparse Search + RRF + Cross-Encoder Reranking."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from fastembed import TextEmbedding
from fastembed.rerank.cross_encoder import TextCrossEncoder
from qdrant_client.models import FieldCondition, Filter, MatchValue
from rank_bm25 import BM25Okapi

from app.config import settings
from app.rag.ingest import get_qdrant_client, load_policy_chunks


@dataclass
class RetrievedClause:
    clause_id: str
    doc_id: str
    text: str
    score: float
    metadata: dict[str, Any]


def _tokenize(text: str) -> list[str]:
    return re.findall(r"[a-z0-9\.\-]+", text.lower())


class HybridPolicyRetriever:
    """Combines dense semantic search (Qdrant) with sparse BM25 and Cross-Encoder reranking."""

    def __init__(
        self,
        client: Any | None = None,
        embedder: Any | None = None,
        reranker: Any | None = None,
    ) -> None:
        self._client = client or get_qdrant_client()
        self._embedder = embedder or TextEmbedding(model_name=settings.embedding_model)
        self._reranker = reranker or TextCrossEncoder(model_name=settings.reranker_model)
        self._chunks = load_policy_chunks()
        self._bm25 = BM25Okapi([_tokenize(c["text"]) for c in self._chunks])

    def search(
        self,
        query: str,
        top_k: int = 4,
        candidate_k: int = 8,
        doc_id_filter: str | None = None,
        use_bm25: bool = True,
        use_reranker: bool = True,
    ) -> list[RetrievedClause]:
        # 1. Dense search in Qdrant (with optional metadata filter)
        query_vec = next(iter(self._embedder.embed([query]))).tolist()
        qdrant_filter = None
        if doc_id_filter:
            qdrant_filter = Filter(
                must=[FieldCondition(key="doc_id", match=MatchValue(value=doc_id_filter))]
            )

        dense_hits = self._client.query_points(
            collection_name=settings.qdrant_collection,
            query=query_vec,
            query_filter=qdrant_filter,
            limit=candidate_k,
            with_payload=True,
        ).points

        # 2. Reciprocal Rank Fusion (RRF) over Dense + optional Sparse BM25
        rrf_k = 60
        fused: dict[str, dict[str, Any]] = {}

        for rank, hit in enumerate(dense_hits, start=1):
            payload = hit.payload or {}
            cid = payload.get("clause_id", str(hit.id))
            fused.setdefault(cid, {"score": 0.0, "payload": payload})
            fused[cid]["score"] += 1.0 / (rrf_k + rank)

        if use_bm25:
            bm25_scores = self._bm25.get_scores(_tokenize(query))
            bm25_ranked = sorted(
                enumerate(bm25_scores), key=lambda x: x[1], reverse=True
            )[:candidate_k]

            for rank, (idx, _bm25_score) in enumerate(bm25_ranked, start=1):
                chunk = self._chunks[idx]
                meta = chunk["metadata"]
                if doc_id_filter and meta.get("doc_id") != doc_id_filter:
                    continue
                cid = meta["clause_id"]
                fused.setdefault(
                    cid, {"score": 0.0, "payload": {"text": chunk["text"], **meta}}
                )
                fused[cid]["score"] += 1.0 / (rrf_k + rank)

        if not fused:
            return []

        candidates = sorted(fused.values(), key=lambda x: x["score"], reverse=True)[:candidate_k]

        # 3. Optional Cross-Encoder Reranking
        if use_reranker:
            texts = [c["payload"]["text"] for c in candidates]
            rerank_scores = list(self._reranker.rerank(query, texts))
            ranked = sorted(
                zip(candidates, rerank_scores),
                key=lambda x: x[1],
                reverse=True,
            )[:top_k]
        else:
            ranked = [(c, c["score"]) for c in candidates[:top_k]]

        results: list[RetrievedClause] = []
        for item, final_score in ranked:
            payload = item["payload"]
            results.append(
                RetrievedClause(
                    clause_id=payload.get("clause_id", "UNKNOWN"),
                    doc_id=payload.get("doc_id", "UNKNOWN"),
                    text=payload.get("text", ""),
                    score=float(final_score),
                    metadata={k: v for k, v in payload.items() if k != "text"},
                )
            )
        return results
