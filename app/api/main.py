"""FastAPI service exposing FinGuard investigation and HITL decision endpoints."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Literal
from uuid import UUID

from fastapi import FastAPI, HTTPException
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from pydantic import BaseModel

from app.agent.graph import build_compliance_graph
from app.config import settings
from app.db.repository import PostgresRepository
from app.rag.retriever import HybridPolicyRetriever


class DecisionRequest(BaseModel):
    decision: Literal["DISMISSED", "MONITOR", "FREEZE_ACCOUNT", "ESCALATE_SAR"]
    reviewed_by: str


@asynccontextmanager
async def lifespan(app: FastAPI):
    repo = PostgresRepository()
    await repo.connect()
    retriever = HybridPolicyRetriever()

    async with AsyncPostgresSaver.from_conn_string(settings.database_url) as checkpointer:
        await checkpointer.setup()
        graph = build_compliance_graph(repo=repo, retriever=retriever, checkpointer=checkpointer)
        app.state.repo = repo
        app.state.graph = graph
        try:
            yield
        finally:
            await repo.close()


app = FastAPI(title="FinGuard Compliance Investigator", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/cases")
async def list_cases():
    return await app.state.repo.list_cases()


@app.post("/investigate/{alert_id}")
async def investigate_alert(alert_id: UUID):
    alert_ctx = await app.state.repo.get_alert_context(alert_id)
    if not alert_ctx:
        raise HTTPException(status_code=404, detail="Alert not found")

    config = {"configurable": {"thread_id": alert_ctx["langgraph_thread_id"]}}
    result = await app.state.graph.ainvoke({"alert_id": str(alert_id)}, config=config)
    return {
        "status": "PENDING_HUMAN_REVIEW",
        "case_id": result["case_id"],
        "thread_id": alert_ctx["langgraph_thread_id"],
        "verdict": result.get("verdict"),
        "sql_evidence": result.get("sql_evidence"),
        "retrieved_clauses": result.get("retrieved_clauses"),
    }


@app.post("/cases/{case_id}/decide")
async def submit_decision(case_id: UUID, body: DecisionRequest):
    cases = await app.state.repo.list_cases()
    target = next((c for c in cases if c["case_id"] == str(case_id)), None)
    if not target:
        raise HTTPException(status_code=404, detail="Case not found")

    config = {"configurable": {"thread_id": target["langgraph_thread_id"]}}
    await app.state.graph.aupdate_state(
        config,
        {"human_decision": body.decision, "reviewed_by": body.reviewed_by},
    )
    final_state = await app.state.graph.ainvoke(None, config=config)
    return {"status": "COMMITTED", "commit_result": final_state.get("commit_result")}
