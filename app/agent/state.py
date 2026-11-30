"""LangGraph state and Pydantic structured output schemas for FinGuard."""

from __future__ import annotations

from typing import Any, Literal, TypedDict

from pydantic import BaseModel, Field


class RetrievalGrade(BaseModel):
    is_relevant: bool = Field(
        description="True if retrieved policy clauses directly address the alert rule and SQL signals."
    )
    reasoning: str = Field(description="Brief explanation of why the clauses are or are not sufficient.")


class ComplianceVerdict(BaseModel):
    recommended_decision: Literal["DISMISSED", "MONITOR", "FREEZE_ACCOUNT", "ESCALATE_SAR"]
    confidence: float = Field(ge=0.0, le=1.0)
    cited_policy_ids: list[str] = Field(
        description="Exact clause IDs (e.g. 'AML-2.1', 'PSD2-ART-97') supporting the decision."
    )
    rationale: str = Field(
        description="Concise investigation summary citing both SQL metrics and policy clauses."
    )


class InvestigationState(TypedDict, total=False):
    alert_id: str
    case_id: str
    account_id: str
    alert_context: dict[str, Any]
    sql_evidence: dict[str, Any]
    policy_query: str
    retrieved_clauses: list[dict[str, Any]]
    is_relevant: bool
    rewrite_count: int
    verdict: dict[str, Any]
    human_decision: str
    reviewed_by: str
    commit_result: dict[str, Any]
