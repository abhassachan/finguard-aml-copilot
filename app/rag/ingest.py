"""Policy document ingestion into Qdrant using LangChain Markdown header splitting + FastEmbed."""

from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Any

from fastembed import TextEmbedding
from langchain_text_splitters import MarkdownHeaderTextSplitter
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, PointStruct, VectorParams

from app.config import settings

POLICY_DIR = Path(__file__).resolve().parents[2] / "data" / "policies"


def get_qdrant_client() -> QdrantClient:
    """Connects to Qdrant server, or falls back to local embedded Qdrant storage."""
    url = settings.qdrant_url
    if url.startswith("http"):
        try:
            client = QdrantClient(url=url, timeout=3.0)
            client.get_collections()
            return client
        except Exception:
            pass
    local_path = Path(__file__).resolve().parents[2] / ".qdrant_local"
    return QdrantClient(path=str(local_path))


def _extract_doc_metadata(raw_text: str, filename: str) -> dict[str, str]:
    doc_id = re.search(r"\*\*Document ID:\*\*\s*(.+)", raw_text)
    jurisdiction = re.search(r"\*\*Jurisdiction:\*\*\s*(.+)", raw_text)
    effective = re.search(r"\*\*Effective Date:\*\*\s*(.+)", raw_text)
    return {
        "source_file": filename,
        "doc_id": doc_id.group(1).strip() if doc_id else filename,
        "jurisdiction": jurisdiction.group(1).strip() if jurisdiction else "UK",
        "effective_date": effective.group(1).strip() if effective else "2025-01-01",
    }


def load_policy_chunks(policy_dir: Path = POLICY_DIR) -> list[dict[str, Any]]:
    splitter = MarkdownHeaderTextSplitter(
        headers_to_split_on=[("#", "document_title"), ("##", "clause_header")],
        strip_headers=False,
    )
    chunks: list[dict[str, Any]] = []

    for md_file in sorted(policy_dir.glob("*.md")):
        raw_text = md_file.read_text(encoding="utf-8")
        base_meta = _extract_doc_metadata(raw_text, md_file.name)
        docs = splitter.split_text(raw_text)

        for idx, doc in enumerate(docs):
            clause_header = doc.metadata.get("clause_header", "")
            clause_match = re.search(r"Clause\s+([A-Z0-9\-\.]+)", clause_header)
            if not clause_match:
                continue
            clause_id = clause_match.group(1)

            chunks.append(
                {
                    "id": str(uuid.uuid5(uuid.NAMESPACE_DNS, f"{md_file.name}:{clause_id}:{idx}")),
                    "text": doc.page_content.strip(),
                    "metadata": {
                        **base_meta,
                        "clause_id": clause_id,
                        "clause_header": clause_header,
                        "document_title": doc.metadata.get("document_title", ""),
                    },
                }
            )
    return chunks


def ingest_policies(client: QdrantClient | None = None) -> int:
    chunks = load_policy_chunks()
    if not chunks:
        raise ValueError(f"No policy markdown files found in {POLICY_DIR}")

    embedder = TextEmbedding(model_name=settings.embedding_model)
    vectors = list(embedder.embed([c["text"] for c in chunks]))
    vector_dim = len(vectors[0])

    owns_client = client is None
    if client is None:
        client = get_qdrant_client()
    collection = settings.qdrant_collection

    if client.collection_exists(collection):
        client.delete_collection(collection)

    client.create_collection(
        collection_name=collection,
        vectors_config=VectorParams(size=vector_dim, distance=Distance.COSINE),
    )

    points = [
        PointStruct(
            id=chunk["id"],
            vector=vec.tolist(),
            payload={"text": chunk["text"], **chunk["metadata"]},
        )
        for chunk, vec in zip(chunks, vectors)
    ]
    client.upsert(collection_name=collection, points=points)
    if owns_client:
        client.close()
    return len(points)


if __name__ == "__main__":
    count = ingest_policies()
    print(f"Ingested {count} policy clauses into Qdrant collection '{settings.qdrant_collection}'.")
