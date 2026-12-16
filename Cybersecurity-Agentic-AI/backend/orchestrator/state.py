"""Shared LangGraph workflow state definition."""

from typing import Any, TypedDict


class AgentWorkflowState(TypedDict, total=False):
    """Typed state passed across all six cybersecurity agents in LangGraph."""

    workflow_run_id: str
    source_type: str
    raw_event: dict[str, Any]
    normalized_event: dict[str, Any]
    detection_result: dict[str, Any]
    investigation_result: dict[str, Any]
    risk_result: dict[str, Any]
    response_result: dict[str, Any]
    report_result: dict[str, Any]
    incident_uid: str
    model_path: str | None
    approved: bool
    preserve_existing_uid: bool
    is_duplicate: bool
    failed_agent: str | None
    error: str | None
    execution_logs: list[dict[str, Any]]
