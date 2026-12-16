"""Dashboard statistics API router backed by live PostgreSQL aggregates."""

from collections import Counter
from datetime import timezone
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import (
    AgentExecutionLog,
    DetectionResult,
    Incident,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
)
from services.auth_service import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])

AGENT_NAMES = [
    "MonitoringAgent",
    "DetectionAgent",
    "InvestigationAgent",
    "RiskAgent",
    "ResponseAgent",
    "ReportingAgent",
]


@router.get("/stats")
def get_dashboard_stats(
    db: Session = Depends(get_db),
    _current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Return real-time SOC KPI counts, distributions, agent statuses, and recent alerts."""
    total_events = db.query(func.count(NetworkEvent.id)).scalar() or 0

    # Evaluate each NetworkEvent once using its latest DetectionResult (excludes unevaluated events).
    latest_det_subq = (
        db.query(
            DetectionResult.event_id.label("event_id"),
            func.max(DetectionResult.id).label("max_id"),
        )
        .group_by(DetectionResult.event_id)
        .subquery()
    )
    normal_events = (
        db.query(func.count(DetectionResult.id))
        .join(latest_det_subq, DetectionResult.id == latest_det_subq.c.max_id)
        .filter(DetectionResult.is_malicious.is_(False))
        .scalar()
        or 0
    )
    malicious_events = (
        db.query(func.count(DetectionResult.id))
        .join(latest_det_subq, DetectionResult.id == latest_det_subq.c.max_id)
        .filter(DetectionResult.is_malicious.is_(True))
        .scalar()
        or 0
    )
    total_attack_classifications = (
        db.query(func.count(DetectionResult.id))
        .filter(DetectionResult.is_malicious.is_(True))
        .scalar()
        or 0
    )
    high_risk_incidents = (
        db.query(func.count(Incident.id))
        .filter(Incident.severity == "High")
        .scalar()
        or 0
    )
    critical_incidents = (
        db.query(func.count(Incident.id))
        .filter(Incident.severity == "Critical")
        .scalar()
        or 0
    )
    pending_approvals = (
        db.query(func.count(ResponseAction.id))
        .filter(ResponseAction.approval_status == "pending")
        .scalar()
        or 0
    )

    attack_rows = (
        db.query(DetectionResult.attack_category, func.count(DetectionResult.id))
        .join(latest_det_subq, DetectionResult.id == latest_det_subq.c.max_id)
        .filter(DetectionResult.is_malicious.is_(True))
        .group_by(DetectionResult.attack_category)
        .all()
    )
    attack_distribution = {str(cat): int(cnt) for cat, cnt in attack_rows}

    severity_rows = (
        db.query(Incident.severity, func.count(Incident.id))
        .group_by(Incident.severity)
        .all()
    )
    raw_sev_counts = {str(sev): int(cnt) for sev, cnt in severity_rows}
    incident_severity_distribution = {
        lvl: raw_sev_counts.get(lvl, 0)
        for lvl in ("Critical", "High", "Medium", "Low")
    }

    # Build Network Traffic Overview timeline (hourly if span <= 48h, otherwise daily)
    ts_rows = db.query(NetworkEvent.event_timestamp, NetworkEvent.created_at).all()
    timestamps = []
    for ev_ts, cr_ts in ts_rows:
        ts_val = ev_ts or cr_ts
        if ts_val is not None:
            if ts_val.tzinfo is None:
                ts_val = ts_val.replace(tzinfo=timezone.utc)
            else:
                ts_val = ts_val.astimezone(timezone.utc)
            timestamps.append(ts_val)

    traffic_granularity = "day"
    traffic_timeline: list[dict[str, Any]] = []
    if timestamps:
        span_seconds = (max(timestamps) - min(timestamps)).total_seconds()
        if span_seconds <= 48 * 3600:
            traffic_granularity = "hour"
            fmt = "%Y-%m-%d %H:00"
        else:
            traffic_granularity = "day"
            fmt = "%Y-%m-%d"
        bucket_counts = Counter(ts.strftime(fmt) for ts in timestamps)
        traffic_timeline = [
            {"bucket": bucket, "count": count}
            for bucket, count in sorted(bucket_counts.items())
        ]

    risk_rows = (
        db.query(RiskAssessment.risk_level, func.count(RiskAssessment.id))
        .group_by(RiskAssessment.risk_level)
        .all()
    )
    risk_distribution = {str(lvl): int(cnt) for lvl, cnt in risk_rows}

    agent_statuses = []
    for agent_name in AGENT_NAMES:
        latest = (
            db.query(AgentExecutionLog)
            .filter(AgentExecutionLog.agent_name == agent_name)
            .order_by(AgentExecutionLog.created_at.desc(), AgentExecutionLog.id.desc())
            .first()
        )
        processed_count = (
            db.query(func.count(AgentExecutionLog.id))
            .filter(AgentExecutionLog.agent_name == agent_name)
            .scalar()
            or 0
        )
        agent_statuses.append(
            {
                "agent_name": agent_name,
                "status": latest.status if latest else "idle",
                "last_executed_at": latest.created_at.isoformat() if latest else None,
                "events_processed": int(processed_count),
                "last_error": latest.error_message if latest else None,
            }
        )

    recent_incidents = (
        db.query(Incident)
        .order_by(Incident.created_at.desc(), Incident.id.desc())
        .limit(10)
        .all()
    )
    recent_alerts = [
        {
            "id": inc.id,
            "incident_uid": inc.incident_uid,
            "title": inc.title,
            "attack_category": inc.attack_category,
            "severity": inc.severity,
            "status": inc.status,
            "created_at": inc.created_at.isoformat(),
        }
        for inc in recent_incidents
    ]

    return {
        "total_events": int(total_events),
        "normal_events": int(normal_events),
        "malicious_events": int(malicious_events),
        "total_attack_classifications": int(total_attack_classifications),
        "high_risk_incidents": int(high_risk_incidents),
        "critical_incidents": int(critical_incidents),
        "pending_approvals": int(pending_approvals),
        "attack_distribution": attack_distribution,
        "incident_severity_distribution": incident_severity_distribution,
        "traffic_granularity": traffic_granularity,
        "traffic_timeline": traffic_timeline,
        "risk_distribution": risk_distribution,
        "agent_statuses": agent_statuses,
        "recent_alerts": recent_alerts,
    }
