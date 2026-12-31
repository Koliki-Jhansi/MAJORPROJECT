"""SQLAlchemy ORM models for the 10 cybersecurity monitoring and response tables."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.connection import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class User(Base):
    """SOC analysts and administrators."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hashed_password: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    feedback_entries: Mapped[list["Feedback"]] = relationship(back_populates="user")
    approved_actions: Mapped[list["ResponseAction"]] = relationship(back_populates="approved_by")
    trained_models: Mapped[list["ModelTrainingHistory"]] = relationship(back_populates="trained_by")


class NetworkEvent(Base):
    """Ingested network flow or security alert events (CSV, Wazuh, Suricata, API)."""

    __tablename__ = "network_events"
    __table_args__ = (
        Index("ix_network_events_capture_session_ts", "capture_session_id", "event_timestamp"),
        Index("ix_network_events_src_ip_ts", "source_ip", "event_timestamp"),
        Index("ix_network_events_dst_ip_port_ts", "destination_ip", "destination_port", "event_timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    event_uid: Mapped[str] = mapped_column(String(128), unique=True, index=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), default="csv", nullable=False)
    source_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    destination_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    source_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    raw_features: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    raw_payload: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="ingested", index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    timestamp_is_explicit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    sensor_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    capture_session_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ground_truth_label: Mapped[str | None] = mapped_column(String(64), nullable=True)
    label_provenance: Mapped[str | None] = mapped_column(String(32), nullable=True)

    detection_results: Mapped[list["DetectionResult"]] = relationship(
        back_populates="event", cascade="all, delete-orphan"
    )
    investigations: Mapped[list["Investigation"]] = relationship(
        back_populates="event", cascade="all, delete-orphan"
    )
    incidents: Mapped[list["Incident"]] = relationship(
        back_populates="event", cascade="all, delete-orphan"
    )
    agent_logs: Mapped[list["AgentExecutionLog"]] = relationship(
        back_populates="event", cascade="all, delete-orphan"
    )


class DetectionResult(Base):
    """Machine learning intrusion detection outputs."""

    __tablename__ = "detection_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    event_id: Mapped[int] = mapped_column(
        ForeignKey("network_events.id", ondelete="CASCADE"), index=True, nullable=False
    )
    model_name: Mapped[str] = mapped_column(String(64), nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    is_malicious: Mapped[bool] = mapped_column(Boolean, index=True, nullable=False)
    predicted_label: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    attack_category: Mapped[str] = mapped_column(String(64), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    class_probabilities: Mapped[dict[str, float]] = mapped_column(JSON, default=dict, nullable=False)
    inference_time_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    event: Mapped["NetworkEvent"] = relationship(back_populates="detection_results")
    investigations: Mapped[list["Investigation"]] = relationship(back_populates="detection_result")
    risk_assessments: Mapped[list["RiskAssessment"]] = relationship(back_populates="detection_result")


class Investigation(Base):
    """Autonomous threat investigation evidence and MITRE ATT&CK mappings."""

    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    event_id: Mapped[int] = mapped_column(
        ForeignKey("network_events.id", ondelete="CASCADE"), index=True, nullable=False
    )
    detection_id: Mapped[int | None] = mapped_column(
        ForeignKey("detection_results.id", ondelete="SET NULL"), index=True, nullable=True
    )
    source_ip: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    destination_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    repeated_pattern_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    mitre_tactics: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    mitre_techniques: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    unavailable_data: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    llm_used: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    llm_provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    event: Mapped["NetworkEvent"] = relationship(back_populates="investigations")
    detection_result: Mapped["DetectionResult | None"] = relationship(back_populates="investigations")
    risk_assessments: Mapped[list["RiskAssessment"]] = relationship(back_populates="investigation")
    incidents: Mapped[list["Incident"]] = relationship(back_populates="investigation")


class RiskAssessment(Base):
    """Transparent risk score calculation and severity classification."""

    __tablename__ = "risk_assessments"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    detection_id: Mapped[int] = mapped_column(
        ForeignKey("detection_results.id", ondelete="CASCADE"), index=True, nullable=False
    )
    investigation_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigations.id", ondelete="SET NULL"), index=True, nullable=True
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_level: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    score_breakdown: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    detection_result: Mapped["DetectionResult"] = relationship(back_populates="risk_assessments")
    investigation: Mapped["Investigation | None"] = relationship(back_populates="risk_assessments")
    incidents: Mapped[list["Incident"]] = relationship(back_populates="risk_assessment")


class Incident(Base):
    """Security incidents created for confirmed malicious activity."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    event_id: Mapped[int] = mapped_column(
        ForeignKey("network_events.id", ondelete="CASCADE"), index=True, nullable=False
    )
    investigation_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True
    )
    risk_assessment_id: Mapped[int | None] = mapped_column(
        ForeignKey("risk_assessments.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    attack_category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    report_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    event: Mapped["NetworkEvent"] = relationship(back_populates="incidents")
    investigation: Mapped["Investigation | None"] = relationship(back_populates="incidents")
    risk_assessment: Mapped["RiskAssessment | None"] = relationship(back_populates="incidents")
    response_actions: Mapped[list["ResponseAction"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    approval_audit_logs: Mapped[list["ApprovalAuditLog"]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="ApprovalAuditLog.created_at.asc(), ApprovalAuditLog.id.asc()",
    )
    feedback_entries: Mapped[list["Feedback"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class ResponseAction(Base):
    """Policy-checked response recommendations, approvals, and simulated executions."""

    __tablename__ = "response_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    policy_allowed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    policy_reason: Mapped[str] = mapped_column(Text, nullable=False)
    simulation_mode: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    requires_approval: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    approval_status: Mapped[str] = mapped_column(String(32), default="pending", index=True, nullable=False)
    execution_status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    approved_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="response_actions")
    approved_by: Mapped["User | None"] = relationship(back_populates="approved_actions")
    audit_logs: Mapped[list["ApprovalAuditLog"]] = relationship(back_populates="response_action")


class ApprovalAuditLog(Base):
    """Immutable audit trail for human-in-the-loop approval and response lifecycle decisions."""

    __tablename__ = "approval_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False
    )
    response_action_id: Mapped[int | None] = mapped_column(
        ForeignKey("response_actions.id", ondelete="SET NULL"), index=True, nullable=True
    )
    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_username: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    previous_incident_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    new_incident_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    policy_allowed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    policy_reason: Mapped[str] = mapped_column(Text, nullable=False)
    simulation_mode: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="approval_audit_logs")
    response_action: Mapped["ResponseAction | None"] = relationship(back_populates="audit_logs")


class AgentExecutionLog(Base):
    """Per-agent execution trace for observability and research timing analysis."""

    __tablename__ = "agent_execution_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    workflow_run_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    event_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_events.id", ondelete="SET NULL"), index=True, nullable=True
    )
    agent_name: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    input_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    output_summary: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    event: Mapped["NetworkEvent | None"] = relationship(back_populates="agent_logs")


class Feedback(Base):
    """Administrator feedback on incident detections for continuous evaluation."""

    __tablename__ = "feedback"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), index=True, nullable=False
    )
    user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    corrected_label: Mapped[str | None] = mapped_column(String(64), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="feedback_entries")
    user: Mapped["User | None"] = relationship(back_populates="feedback_entries")


class ModelTrainingHistory(Base):
    """Experimental metrics and artifact metadata for trained intrusion detection models."""

    __tablename__ = "model_training_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    model_name: Mapped[str] = mapped_column(String(64), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(64), nullable=False)
    dataset_rows: Mapped[int] = mapped_column(Integer, nullable=False)
    feature_count: Mapped[int] = mapped_column(Integer, nullable=False)
    accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    precision_score: Mapped[float] = mapped_column(Float, nullable=False)
    recall_score: Mapped[float] = mapped_column(Float, nullable=False)
    f1_score: Mapped[float] = mapped_column(Float, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False)
    confusion_matrix: Mapped[list[list[int]]] = mapped_column(JSON, default=list, nullable=False)
    class_labels: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    artifact_path: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    trained_by_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    trained_by: Mapped["User | None"] = relationship(back_populates="trained_models")


class ChatbotSession(Base):
    """User-scoped multilingual cybersecurity assistant conversation sessions."""

    __tablename__ = "chatbot_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    session_uid: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), default="Security Assistant Session", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    messages: Mapped[list["ChatbotMessage"]] = relationship(
        back_populates="session", cascade="all, delete-orphan"
    )


class ChatbotMessage(Base):
    """Messages and structured incident triage outputs within a chatbot session."""

    __tablename__ = "chatbot_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    session_id: Mapped[int] = mapped_column(
        ForeignKey("chatbot_sessions.id", ondelete="CASCADE"), index=True, nullable=False
    )
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    original_text: Mapped[str] = mapped_column(Text, nullable=False)
    detected_language: Mapped[str] = mapped_column(String(16), default="en", nullable=False)
    normalized_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    translation_uncertain: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    extracted_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    priority: Mapped[str | None] = mapped_column(String(16), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), index=True, nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    session: Mapped["ChatbotSession"] = relationship(back_populates="messages")
