"""Cyclic Corrective-RAG + SQL-Tool LangGraph agent with Human-in-the-Loop checkpointing."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph

from app.agent.state import ComplianceVerdict, InvestigationState, RetrievalGrade
from app.config import settings
from app.db.repository import PostgresRepository
from app.rag.retriever import HybridPolicyRetriever


def _get_llm() -> ChatOpenAI:
    return ChatOpenAI(
        model=settings.llm_model,
        api_key=settings.openai_api_key,
        base_url=settings.openai_base_url,
        temperature=0.0,
    )


def build_compliance_graph(
    repo: PostgresRepository,
    retriever: HybridPolicyRetriever,
    checkpointer: BaseCheckpointSaver | None = None,
):
    async def triage_alert(state: InvestigationState) -> dict[str, Any]:
        alert_ctx = await repo.get_alert_context(UUID(state["alert_id"]))
        if not alert_ctx:
            raise ValueError(f"Alert {state['alert_id']} not found")

        initial_query = (
            f"{alert_ctx['rule_code']} {alert_ctx['kyc_tier']} "
            f"ip_country={alert_ctx.get('ip_country')} amount={alert_ctx['amount_minor']}"
        )
        return {
            "case_id": alert_ctx["case_id"],
            "account_id": alert_ctx["account_id"],
            "alert_context": alert_ctx,
            "policy_query": initial_query,
            "rewrite_count": 0,
        }

    async def gather_sql_evidence(state: InvestigationState) -> dict[str, Any]:
        acct_uuid = UUID(state["account_id"])
        velocity = await repo.get_account_velocity(acct_uuid)
        structuring = await repo.detect_structuring(acct_uuid)
        risk_txs = await repo.get_risk_context(acct_uuid)
        counterparties = await repo.get_counterparty_summary(acct_uuid)
        return {
            "sql_evidence": {
                "velocity": velocity,
                "structuring_clusters": structuring,
                "risk_transactions": risk_txs,
                "counterparty_summary": counterparties,
            }
        }

    async def retrieve_policies(state: InvestigationState) -> dict[str, Any]:
        hits = retriever.search(state["policy_query"], top_k=4)
        clauses = [
            {
                "clause_id": h.clause_id,
                "doc_id": h.doc_id,
                "score": h.score,
                "text": h.text,
            }
            for h in hits
        ]
        return {"retrieved_clauses": clauses}

    async def grade_policies(state: InvestigationState) -> dict[str, Any]:
        llm = _get_llm().with_structured_output(RetrievalGrade)
        clauses_text = "\n\n".join(
            f"[{c['clause_id']}] {c['text']}" for c in state.get("retrieved_clauses", [])
        )
        prompt = (
            f"Alert Rule: {state['alert_context']['rule_code']}\n"
            f"SQL Evidence Summary: {json.dumps(state['sql_evidence'], default=str)[:1500]}\n\n"
            f"Retrieved Policy Clauses:\n{clauses_text}\n\n"
            "Do these clauses provide clear rules for deciding this case?"
        )
        grade: RetrievalGrade = await llm.ainvoke(
            [
                SystemMessage(content="You are a strict FinTech compliance retrieval grader."),
                HumanMessage(content=prompt),
            ]
        )
        return {"is_relevant": grade.is_relevant}

    async def rewrite_query(state: InvestigationState) -> dict[str, Any]:
        llm = _get_llm()
        resp = await llm.ainvoke(
            [
                SystemMessage(
                    content="Rewrite the compliance search query to target AML, PSD2, or MCC policy clauses. Return only the query string."
                ),
                HumanMessage(
                    content=(
                        f"Previous query: {state['policy_query']}\n"
                        f"Rule: {state['alert_context']['rule_code']}\n"
                        f"SQL signals: {json.dumps(state['sql_evidence'], default=str)[:800]}"
                    )
                ),
            ]
        )
        return {
            "policy_query": str(resp.content).strip(),
            "rewrite_count": state.get("rewrite_count", 0) + 1,
        }

    def route_after_grading(state: InvestigationState) -> str:
        if state.get("is_relevant", False) or state.get("rewrite_count", 0) >= 2:
            return "synthesize_verdict"
        return "rewrite_query"

    async def synthesize_verdict(state: InvestigationState) -> dict[str, Any]:
        llm = _get_llm().with_structured_output(ComplianceVerdict)
        clauses_text = "\n\n".join(
            f"[{c['clause_id']} | {c['doc_id']}]\n{c['text']}"
            for c in state.get("retrieved_clauses", [])
        )
        prompt = (
            f"Alert Context:\n{json.dumps(state['alert_context'], indent=2)}\n\n"
            f"SQL Evidence:\n{json.dumps(state['sql_evidence'], indent=2, default=str)}\n\n"
            f"Policy Clauses:\n{clauses_text}\n\n"
            "Produce a grounded compliance verdict citing exact SQL numbers and clause IDs."
        )
        verdict: ComplianceVerdict = await llm.ainvoke(
            [
                SystemMessage(
                    content=(
                        "You are a senior FinTech AML/Compliance Investigator. "
                        "Never invent policy clauses or metrics not present in the context."
                    )
                ),
                HumanMessage(content=prompt),
            ]
        )
        verdict_dict = verdict.model_dump()
        await repo.save_agent_proposal(
            case_id=UUID(state["case_id"]),
            summary=verdict.rationale,
            confidence=verdict.confidence,
            cited_policy_ids=verdict.cited_policy_ids,
        )
        return {"verdict": verdict_dict}

    async def commit_decision(state: InvestigationState) -> dict[str, Any]:
        decision = state.get("human_decision") or state["verdict"]["recommended_decision"]
        reviewer = state.get("reviewed_by") or "officer:unspecified"
        result = await repo.commit_case_decision(
            case_id=UUID(state["case_id"]),
            decision=decision,
            reviewed_by=reviewer,
        )
        return {"commit_result": result}

    builder = StateGraph(InvestigationState)
    builder.add_node("triage_alert", triage_alert)
    builder.add_node("gather_sql_evidence", gather_sql_evidence)
    builder.add_node("retrieve_policies", retrieve_policies)
    builder.add_node("grade_policies", grade_policies)
    builder.add_node("rewrite_query", rewrite_query)
    builder.add_node("synthesize_verdict", synthesize_verdict)
    builder.add_node("commit_decision", commit_decision)

    builder.add_edge(START, "triage_alert")
    builder.add_edge("triage_alert", "gather_sql_evidence")
    builder.add_edge("gather_sql_evidence", "retrieve_policies")
    builder.add_edge("retrieve_policies", "grade_policies")
    builder.add_conditional_edges(
        "grade_policies",
        route_after_grading,
        {
            "synthesize_verdict": "synthesize_verdict",
            "rewrite_query": "rewrite_query",
        },
    )
    builder.add_edge("rewrite_query", "retrieve_policies")
    builder.add_edge("synthesize_verdict", "commit_decision")
    builder.add_edge("commit_decision", END)

    return builder.compile(
        checkpointer=checkpointer,
        interrupt_before=["commit_decision"],
    )
