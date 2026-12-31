"""Priority assessment for chatbot-reported cybersecurity incidents."""

from __future__ import annotations

from typing import Any, Literal

from services.chatbot_extractor import StructuredIncidentExtraction

PriorityLevel = Literal["Critical", "High", "Medium", "Low"]


def assess_incident_priority(extraction: StructuredIncidentExtraction) -> dict[str, Any]:
    """Assess priority (Critical/High/Medium/Low) separately from model confidence.

    Insufficient/unknown evidence never auto-escalates to Critical and never dismisses as Low.
    """
    text_lower = extraction.normalized_description.lower()
    cat = extraction.suspected_attack_category
    inc_type = extraction.incident_type

    if extraction.intent in {
        "password_recovery",
        "pin_recovery",
        "account_access_help",
        "wifi_troubleshooting",
        "internet_connectivity_help",
        "general_technical_support",
    } or (
        extraction.intent == "general_cybersecurity_question" and inc_type == "General Cybersecurity Question"
    ):
        return {
            "priority": "Not Applicable",
            "severity": "Not Applicable",
            "urgency": "Normal",
            "triage_state": "Support / Informational (No Incident)",
            "requires_human_review": False,
            "rationale": (
                "Ordinary account/device support or informational request with no compromise indicators; "
                "no cybersecurity incident severity assigned."
            ),
            "factors": [f"support_intent:{extraction.intent}"],
        }

    if inc_type == "Normal / Non-Threat" or cat == "BENIGN":
        return {
            "priority": "Low",
            "severity": "Low",
            "urgency": "Low",
            "triage_state": "Triaged (Normal Activity)",
            "requires_human_review": False,
            "rationale": "Activity appears consistent with normal, authorized usage with no malicious indicators.",
            "factors": ["benign_context"],
        }

    # Unknown or insufficient evidence -> Medium triage (never Critical, never Low)
    if extraction.evidence_availability == "insufficient" or cat == "UNCERTAIN":
        return {
            "priority": "Medium",
            "severity": "Unknown",
            "urgency": "Normal",
            "triage_state": "Unknown / Needs Triage",
            "requires_human_review": True,
            "rationale": (
                "Evidence is insufficient or translation is uncertain; assigned Medium triage priority "
                "(severity remains Unknown) for analyst verification rather than assuming Critical or Low."
            ),
            "factors": ["insufficient_or_uncertain_evidence"],
        }

    score = 0
    factors: list[str] = []

    # 1. Category / potential impact
    high_impact_cats = {"Infiltration", "Web Attack – SQL Injection", "DDoS", "Bot"}
    med_high_cats = {"Brute Force", "Web Attack – XSS", "DoS", "Phishing"}
    if cat in high_impact_cats or inc_type in {"Malware Suspicion", "SQL Injection", "DDoS", "Infiltration", "Financial Account Compromise / Unauthorized Transaction"}:
        score += 35
        factors.append(f"high_impact_category:{inc_type}")
    elif cat in med_high_cats or inc_type in {"Suspicious Login", "Suspicious Login / Possible Account Takeover", "Phishing", "Brute Force", "XSS"}:
        score += 30
        factors.append(f"moderate_high_category:{inc_type}")
    else:
        score += 15
        factors.append(f"recon_or_other:{inc_type}")

    # 2. Ongoing compromise / operational disruption cues
    ongoing_cues = ["ongoing", "right now", "currently", "server down", "unavailable", "cannot access", "locked out", "stolen", "exfiltrat", "ransom", "encrypted", "bypass"]
    if any(cue in text_lower for cue in ongoing_cues):
        score += 30
        factors.append("ongoing_compromise_or_outage")

    # 3. Critical asset / business impact cues
    critical_assets = ["Database Server", "Online Banking / Payment System", "Banking / Financial Account", "Authentication / Login Portal", "Web Application / Server"]
    if extraction.affected_asset in critical_assets or any(w in text_lower for w in ["admin", "production", "customer", "confidential", "financial"]):
        score += 25
        factors.append("critical_asset_or_sensitive_data")
    elif extraction.affected_asset:
        score += 10
        factors.append(f"affected_asset:{extraction.affected_asset}")

    # 4. Evidence strength
    if extraction.evidence_availability == "confirmed_indicators":
        score += 10
        factors.append("confirmed_indicators")

    if score >= 80:
        priority: PriorityLevel = "Critical"
        urgency: Literal["Immediate", "High", "Normal", "Low"] = "Immediate"
    elif score >= 55:
        priority = "High"
        urgency = "High"
    elif score >= 30:
        priority = "Medium"
        urgency = "Normal"
    else:
        priority = "Low"
        urgency = "Low"

    return {
        "priority": priority,
        "severity": priority,
        "urgency": urgency,
        "triage_state": "Triaged",
        "requires_human_review": priority in {"Critical", "High"} or extraction.translation_uncertain,
        "rationale": (
            f"Priority {priority} (score {score}/100, separate from ML/NLP confidence {extraction.confidence:.0%}) "
            f"based on: {', '.join(factors)}."
        ),
        "factors": factors,
    }
