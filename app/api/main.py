"""FastAPI service exposing FinGuard investigation and HITL decision endpoints."""

from __future__ import annotations

import asyncio
from collections import defaultdict
from contextlib import asynccontextmanager
import hmac
import json
from pathlib import Path
from typing import AsyncIterator, Literal
from uuid import UUID

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from pydantic import BaseModel, ConfigDict

from app.agent.graph import build_compliance_graph
from app.config import settings
from app.db.repository import CaseAlreadyDecidedError, FINAL_DECISIONS, PostgresRepository
from app.rag.retriever import HybridPolicyRetriever

# Per-case asyncio locks cover a single server process only; multi-worker deployments
# rely on PostgreSQL SELECT ... FOR UPDATE in commit_case_decision as the DB safeguard.
_case_locks: dict[tuple[int, str], asyncio.Lock] = defaultdict(asyncio.Lock)


def _get_case_lock(case_id: UUID) -> asyncio.Lock:
    return _case_locks[(id(asyncio.get_running_loop()), str(case_id))]


def _parse_officer_keys(raw: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for entry in raw.split(","):
        item = entry.strip()
        if "=" not in item:
            continue
        token, officer_id = item.split("=", 1)
        token = token.strip()
        officer_id = officer_id.strip()
        if not token or not officer_id:
            continue
        mapping[token] = officer_id
    return mapping


def require_officer(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> str:
    keys = _parse_officer_keys(settings.officer_api_keys)
    if not keys or not x_api_key:
        raise HTTPException(status_code=401, detail="Invalid or missing officer API key")

    provided = x_api_key.encode("utf-8")
    matched_officer: str | None = None
    for token, officer_id in keys.items():
        if hmac.compare_digest(provided, token.encode("utf-8")):
            matched_officer = officer_id
    if matched_officer is None:
        raise HTTPException(status_code=401, detail="Invalid or missing officer API key")
    return matched_officer


class DecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: Literal["DISMISSED", "MONITOR", "FREEZE_ACCOUNT", "ESCALATE_SAR"]


@asynccontextmanager
async def lifespan(app: FastAPI):
    repo = PostgresRepository()
    await repo.connect()
    retriever = HybridPolicyRetriever()

    async with AsyncPostgresSaver.from_conn_string(settings.database_url) as checkpointer:
        await checkpointer.setup()
        graph = build_compliance_graph(repo=repo, retriever=retriever, checkpointer=checkpointer)
        app.state.repo = repo
        app.state.retriever = retriever
        app.state.graph = graph
        try:
            yield
        finally:
            await repo.close()


app = FastAPI(title="FinGuard Compliance Investigator", version="0.1.0", lifespan=lifespan)

STATIC_INDEX = Path(__file__).resolve().parents[1] / "static" / "index.html"


@app.get("/", include_in_schema=False)
async def dashboard() -> FileResponse:
    return FileResponse(STATIC_INDEX)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/ready")
async def health_ready() -> dict[str, str]:
    try:
        async with app.state.repo.pool.acquire() as conn:
            await conn.fetchval("SELECT 1;")
        app.state.retriever._client.get_collections()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Service not ready: {exc}") from exc
    return {"status": "ready", "postgres": "ok", "qdrant": "ok"}


@app.get("/cases")
async def list_cases():
    return await app.state.repo.list_cases()


@app.post("/investigate/{alert_id}")
async def investigate_alert(alert_id: UUID):
    alert_ctx = await app.state.repo.get_alert_context(alert_id)
    if not alert_ctx:
        raise HTTPException(status_code=404, detail="Alert not found")
    if alert_ctx.get("case_decision") in FINAL_DECISIONS:
        raise HTTPException(status_code=409, detail="Case has already been decided")

    config = {"configurable": {"thread_id": alert_ctx["langgraph_thread_id"]}}
    try:
        result = await app.state.graph.ainvoke({"alert_id": str(alert_id)}, config=config)
    except CaseAlreadyDecidedError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "status": "PENDING_HUMAN_REVIEW",
        "case_id": result["case_id"],
        "thread_id": alert_ctx["langgraph_thread_id"],
        "verdict": result.get("verdict"),
        "sql_evidence": result.get("sql_evidence"),
        "retrieved_clauses": result.get("retrieved_clauses"),
    }


@app.get("/investigate/{alert_id}/stream")
async def stream_investigation(alert_id: UUID):
    alert_ctx = await app.state.repo.get_alert_context(alert_id)
    if not alert_ctx:
        raise HTTPException(status_code=404, detail="Alert not found")
    if alert_ctx.get("case_decision") in FINAL_DECISIONS:
        raise HTTPException(status_code=409, detail="Case has already been decided")

    config = {"configurable": {"thread_id": alert_ctx["langgraph_thread_id"]}}

    async def event_stream() -> AsyncIterator[str]:
        async for update in app.state.graph.astream(
            {"alert_id": str(alert_id)}, config=config, stream_mode="updates"
        ):
            for node_name, payload in update.items():
                event = {"node": node_name, "data": payload}
                yield f"data: {json.dumps(event, default=str)}\n\n"
        yield f"data: {json.dumps({'node': '__interrupt__', 'status': 'PENDING_HUMAN_REVIEW'})}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@app.post("/cases/{case_id}/decide")
async def submit_decision(
    case_id: UUID,
    body: DecisionRequest,
    officer_id: str = Depends(require_officer),
):
    async with _get_case_lock(case_id):
        cases = await app.state.repo.list_cases()
        target = next((c for c in cases if c["case_id"] == str(case_id)), None)
        if not target:
            raise HTTPException(status_code=404, detail="Case not found")
        if target["decision"] in FINAL_DECISIONS:
            raise HTTPException(status_code=409, detail="Case has already been decided")

        config = {"configurable": {"thread_id": target["langgraph_thread_id"]}}
        snapshot = await app.state.graph.aget_state(config)
        if snapshot is None or "commit_decision" not in (snapshot.next or ()):
            raise HTTPException(status_code=409, detail="No investigation paused at commit_decision")

        await app.state.graph.aupdate_state(
            config,
            {"human_decision": body.decision, "reviewed_by": officer_id},
        )
        try:
            final_state = await app.state.graph.ainvoke(None, config=config)
        except CaseAlreadyDecidedError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"status": "COMMITTED", "commit_result": final_state.get("commit_result")}
