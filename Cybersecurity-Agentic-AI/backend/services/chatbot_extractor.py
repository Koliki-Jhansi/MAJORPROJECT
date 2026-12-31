"""Structured incident extraction from normalized natural-language reports."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from ml.nlp_classifier import analyze_incident_description

IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

ASSET_PATTERNS: list[tuple[str, str]] = [
    (r"\b(banking|payment|finance)\s+(portal|app|website|server|system)\b", "Online Banking / Payment System"),
    (r"\b(bank\s+account|financial\s+account|bank\s+transactions?|checking\s+account|savings\s+account)\b", "Banking / Financial Account"),
    (r"\b(login\s+portal|auth\s+server|sso|identity\s+provider|active\s+directory)\b", "Authentication / Login Portal"),
    (r"\b(database|sql\s+server|postgres|mysql|oracle|mongodb)\b", "Database Server"),
    (r"\b(web\s*site|web\s*server|public\s+website|api\s+gateway|web\s+app)\b", "Web Application / Server"),
    (r"\b(email|mail\s+server|outlook|gmail|inbox)\b", "Email Account / Mail Service"),
    (r"\b(laptop|workstation|desktop|endpoint|pc|computer|device)\b", "User Endpoint / Workstation"),
    (r"\b(internal\s+network|corporate\s+network|intranet|server)\b", "Internal Network / Server"),
]

CATEGORY_RULES: list[tuple[str, str, list[str]]] = [
    ("Financial Account Compromise / Unauthorized Transaction", "Financial Account Compromise / Unauthorized Transaction", ["transactions i did not make", "transaction i did not make", "unknown bank transactions", "unknown bank transaction", "money transferred without my permission", "transferred without my permission", "unauthorized transaction", "unauthorized transactions", "unknown transaction", "unknown transactions", "unrecognized transaction", "unrecognized transactions", "fraudulent transaction", "fraudulent transactions"]),
    ("Phishing", "Phishing", ["phishing", "fake email", "spoofed email", "suspicious link", "credential harvest", "click link"]),
    ("Malware Suspicion", "Bot", ["malware", "ransomware", "virus", "trojan", "worm", "infected", "c2", "command and control"]),
    ("Suspicious Login / Possible Account Takeover", "Suspicious Login / Possible Account Takeover", ["changed my password", "password was changed", "without permission", "account takeover", "hijacked account", "unauthorized password change"]),
    ("Suspicious Login", "Suspicious Login", ["suspicious login", "unknown login", "unrecognized login", "unauthorized login", "impossible travel", "foreign login", "logged into", "unknown location"]),
    ("Brute Force", "Brute Force", ["brute force", "password guessing", "repeated login", "failed login", "credential stuffing", "multiple failed", "repeated password", "failed attempts"]),
    ("SQL Injection", "Web Attack – SQL Injection", ["sql injection", "sqli", "malicious sql", "database query", "union select"]),
    ("XSS", "Web Attack – XSS", ["xss", "cross-site scripting", "malicious script", "injected javascript", "cookie theft"]),
    ("DDoS", "DDoS", ["ddos", "distributed denial", "excessive traffic", "website unavailable", "server down", "flood"]),
    ("DoS", "DoS", ["dos", "denial of service", "single source overload"]),
    ("Port Scan", "PortScan", ["port scan", "portscan", "probing ports", "open ports"]),
    ("Infiltration", "Infiltration", ["infiltration", "lateral movement", "pivoting", "data exfiltration", "confidential files", "hacked"]),
]


IntentType = Literal[
    "password_recovery",
    "pin_recovery",
    "account_access_help",
    "wifi_troubleshooting",
    "internet_connectivity_help",
    "general_technical_support",
    "security_incident_report",
    "general_cybersecurity_question",
    "uncertain",
]

COMPROMISE_INDICATORS: list[str] = [
    "unauthorized",
    "someone logged",
    "unknown location",
    "unrecognized login",
    "suspicious login",
    "account takeover",
    "changed my password",
    "password was changed",
    "without my permission",
    "transactions i did not make",
    "unknown bank transaction",
    "unauthorized transaction",
    "money transferred",
    "hacked",
    "compromised",
    "phishing",
    "fake email",
    "malware",
    "ransomware",
    "virus",
    "trojan",
    "ddos",
    "brute force",
    "sql injection",
    "xss",
    "port scan",
    "infiltration",
    "lateral movement",
    "stolen",
]


class StructuredIncidentExtraction(BaseModel):
    """Validated structured representation of a chatbot-reported cybersecurity problem or support request."""

    intent: IntentType = "uncertain"
    incident_type: str = Field(..., max_length=96)
    incident_description: str = Field(..., max_length=2000)
    affected_asset: str | None = Field(default=None, max_length=128)
    source_ip: str | None = Field(default=None, max_length=64)
    source_language: str = Field(..., max_length=16)
    source_language_name: str = Field(..., max_length=64)
    translation_uncertain: bool = False
    normalized_description: str = Field(..., max_length=2000)
    suspected_attack_category: str = Field(..., max_length=96)
    severity: Literal["Critical", "High", "Medium", "Low", "Unknown", "Not Applicable"] = "Unknown"
    urgency: Literal["Immediate", "High", "Normal", "Low", "Unknown"] = "Unknown"
    evidence_availability: Literal["confirmed_indicators", "partial_user_report", "insufficient", "not_applicable"] = "insufficient"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    uncertainty_reason: str | None = None
    follow_up_questions: list[str] = Field(default_factory=list)
    recommended_next_action: str = Field(..., max_length=512)


def _extract_asset(normalized_lower: str) -> str | None:
    for pattern, label in ASSET_PATTERNS:
        if re.search(pattern, normalized_lower):
            return label
    return None


def _extract_source_ip(text: str) -> str | None:
    m = IPV4_RE.search(text or "")
    return m.group(0) if m else None


def extract_structured_incident(
    *,
    original_message: str,
    normalized_description: str,
    source_language: str,
    source_language_name: str,
    translation_uncertain: bool,
) -> StructuredIncidentExtraction:
    """Extract validated incident fields strictly from message evidence without inventing details."""
    norm_clean = (normalized_description or "").strip()
    norm_lower = norm_clean.lower()

    affected_asset = _extract_asset(norm_lower)
    source_ip = _extract_source_ip(f"{original_message} {norm_clean}")

    # 0. Check for ordinary support / informational intents ONLY when no compromise indicators exist
    has_compromise_cue = any(cue in norm_lower for cue in COMPROMISE_INDICATORS) or bool(source_ip)
    if not has_compromise_cue:
        pin_match = bool(re.search(r"\b(forgot|forgotten|lost|reset)\b.{0,24}\bpin\b", norm_lower)) or any(
            c in norm_lower for c in ["pin recovery"]
        )
        pwd_advice_cues = [
            "strong password", "password advice", "password best practice", "good password",
            "how to create a password", "what is ", "how does ", "explain ", "difference between ", "how to protect ",
        ]
        pwd_match = bool(re.search(r"\b(forgot|forgotten|lost|reset|recover)\b.{0,24}\b(password|passcode)\b", norm_lower)) or any(
            c in norm_lower
            for c in [
                "password recovery", "gmail password", "unable to open my laptop", "unable to open laptop",
                "cannot open laptop", "cannot open my laptop", "locked out of my laptop",
            ]
        )
        wifi_cues = [
            "wi-fi", "wifi", "wireless network", "connected to wi-fi", "connected to wifi",
            "wifi connected", "wi-fi connected", "wifi keeps disconnecting", "wifi not working",
        ]
        net_cues = [
            "cannot access the internet", "can't access the internet", "no internet",
            "internet not working", "internet connection", "dns", "no network access",
        ]
        access_cues = ["account locked", "locked out of account", "cannot access my account", "unlock account"]
        tech_cues = [
            "printer not working", "bluetooth not working", "audio not working", "screen flickering",
            "blue screen", "laptop running slow", "update failed", "software crashing",
        ]

        support_intent: IntentType | None = None
        support_label = ""
        if any(c in norm_lower for c in pwd_advice_cues):
            support_intent = "general_cybersecurity_question"
            support_label = "General Cybersecurity Question"
        elif pin_match:
            support_intent = "pin_recovery"
            support_label = "PIN Recovery Support"
        elif pwd_match:
            support_intent = "password_recovery"
            support_label = "Password Recovery Support"
        elif any(c in norm_lower for c in wifi_cues):
            support_intent = "wifi_troubleshooting"
            support_label = "Wi-Fi & Connectivity Support"
        elif any(c in norm_lower for c in net_cues):
            support_intent = "internet_connectivity_help"
            support_label = "Internet Connectivity Support"
        elif any(c in norm_lower for c in access_cues):
            support_intent = "account_access_help"
            support_label = "Account Access Support"
        elif any(c in norm_lower for c in tech_cues):
            support_intent = "general_technical_support"
            support_label = "General Technical Support"

        if support_intent is not None:
            support_followups: list[str] = []
            if support_intent in {"password_recovery", "pin_recovery"}:
                if not any(os_kw in norm_lower for os_kw in ["windows", "mac", "macos", "linux", "ubuntu", "gmail"]):
                    support_followups.append("Which operating system or account are you using (Windows, macOS, Linux, or online account)?")
                if not any(acc_kw in norm_lower for acc_kw in ["microsoft", "apple", "local account", "domain", "work account", "gmail"]):
                    support_followups.append("Are you signing in with an online account (Microsoft/Google/Apple) or a local device account?")
                if support_intent == "password_recovery" and "pin" not in norm_lower and "gmail" not in norm_lower:
                    support_followups.append("Did you forget your account password or your sign-in PIN?")
            elif support_intent in {"wifi_troubleshooting", "internet_connectivity_help"}:
                support_followups.append("Does this happen on other devices connected to the same Wi-Fi network?")
                support_followups.append("Are you using a VPN, proxy, or corporate network, and do you see any DNS or 'No Internet' error?")
            elif support_intent == "account_access_help":
                support_followups.append("Which account or service is locked, and are you seeing a specific error message?")
            elif support_intent == "general_technical_support":
                support_followups.append("When did the issue start, and did any recent update or hardware change happen?")

            return StructuredIncidentExtraction(
                intent=support_intent,
                incident_type=support_label,
                incident_description=original_message.strip()[:2000],
                affected_asset=affected_asset,
                source_ip=None,
                source_language=source_language,
                source_language_name=source_language_name,
                translation_uncertain=translation_uncertain,
                normalized_description=norm_clean[:2000],
                suspected_attack_category="Support (Non-Incident)",
                severity="Not Applicable",
                urgency="Normal",
                evidence_availability="not_applicable",
                confidence=0.92 if not translation_uncertain else 0.70,
                uncertainty_reason=(
                    "Input translation had low certainty; verify interpreted support request."
                    if translation_uncertain
                    else None
                ),
                follow_up_questions=support_followups,
                recommended_next_action="Follow the troubleshooting/recovery steps; no security investigation required.",
            )

    # 1. Check explicit rule-based cybersecurity incident cues (covers Phishing, Malware, Suspicious Login, etc.)
    matched_type: str | None = None
    matched_cat: str | None = None
    matched_hits = 0
    for inc_type, attack_cat, keywords in CATEGORY_RULES:
        hits = sum(1 for kw in keywords if kw in norm_lower)
        if hits > matched_hits:
            matched_hits = hits
            matched_type = inc_type
            matched_cat = attack_cat

    # 2. Consult the existing separate TF-IDF + LogisticRegression NLP classifier when text is rich enough
    nlp_res: dict[str, Any] | None = None
    if len(norm_clean.split()) >= 4:
        try:
            nlp_res = analyze_incident_description(norm_clean)
        except Exception:
            nlp_res = None

    confidence = 0.35
    uncertainty_reasons: list[str] = []
    if translation_uncertain:
        uncertainty_reasons.append(
            "Input translation/normalization had low certainty; verify interpreted description."
        )

    nlp_lbl = (nlp_res or {}).get("detected_attack_type") or (nlp_res or {}).get("predicted_label")
    nlp_conf = float((nlp_res or {}).get("confidence", 0.0) or 0.0)

    if matched_type and matched_hits >= 1:
        incident_type = matched_type
        suspected_cat = matched_cat or matched_type
        confidence = min(0.90, 0.55 + 0.15 * matched_hits)
    elif nlp_res and nlp_lbl not in {None, "UNCERTAIN"}:
        lbl = str(nlp_lbl)
        incident_type = "Normal / Non-Threat" if lbl == "BENIGN" else lbl
        suspected_cat = lbl
        confidence = nlp_conf or 0.5
    else:
        incident_type = "Uncertain"
        suspected_cat = "UNCERTAIN"
        confidence = nlp_conf if nlp_conf > 0 else 0.25
        uncertainty_reasons.append(
            "Message lacks specific cybersecurity indicators to confirm an attack category."
        )

    # Evidence availability
    has_concrete_indicator = bool(source_ip or matched_hits >= 2 or (nlp_res and nlp_conf >= 0.55))
    if incident_type == "Uncertain" or len(norm_clean) < 10 or translation_uncertain:
        evidence_availability: Literal["confirmed_indicators", "partial_user_report", "insufficient"] = "insufficient"
    elif has_concrete_indicator:
        evidence_availability = "confirmed_indicators"
    else:
        evidence_availability = "partial_user_report"

    if incident_type == "Financial Account Compromise / Unauthorized Transaction" and affected_asset is None:
        affected_asset = "Banking / Financial Account"

    # Follow-up questions when essential details are missing
    follow_ups: list[str] = []
    if affected_asset is None and incident_type != "Normal / Non-Threat":
        follow_ups.append("Which specific system, account, website, or device is affected?")
    if incident_type == "Uncertain":
        follow_ups.append("What unusual behavior did you observe (e.g., unknown login, suspicious email, slow server, or malware alert)?")
    if incident_type == "Financial Account Compromise / Unauthorized Transaction":
        follow_ups.append("Are the unauthorized transactions still ongoing?")
        follow_ups.append("Is your bank account still accessible, or have you been locked out?")
    if incident_type in {"Suspicious Login", "Suspicious Login / Possible Account Takeover"}:
        follow_ups.append("Can you still access the account, or have you been locked out?")
        follow_ups.append("Do you see any unfamiliar login activity, unknown IP addresses, or unrecognized devices in your account security logs?")
    if source_ip is None and suspected_cat in {"DDoS", "DoS", "Brute Force", "PortScan"}:
        follow_ups.append("Do you see an unfamiliar source IP address, location, or sender in your logs or alert?")
    if evidence_availability == "insufficient":
        follow_ups.append("Is the issue currently ongoing, and are any users or services disrupted?")

    if incident_type == "Normal / Non-Threat":
        intent: IntentType = "general_cybersecurity_question"
        next_action = "No containment needed; continue standard monitoring."
    elif incident_type == "Uncertain":
        intent = "uncertain"
        next_action = "Gather the requested context and escalate to a security analyst for triage."
    elif evidence_availability == "insufficient":
        intent = "security_incident_report"
        next_action = "Gather the requested context and escalate to a security analyst for triage."
    else:
        intent = "security_incident_report"
        next_action = "Review immediate containment guidance and route through six-agent investigation."

    return StructuredIncidentExtraction(
        intent=intent,
        incident_type=incident_type,
        incident_description=original_message.strip()[:2000],
        affected_asset=affected_asset,
        source_ip=source_ip,
        source_language=source_language,
        source_language_name=source_language_name,
        translation_uncertain=translation_uncertain,
        normalized_description=norm_clean[:2000],
        suspected_attack_category=suspected_cat,
        severity="Unknown",
        urgency="Unknown",
        evidence_availability=evidence_availability,
        confidence=round(min(1.0, max(0.0, confidence)), 4),
        uncertainty_reason=" ".join(uncertainty_reasons) if uncertainty_reasons else None,
        follow_up_questions=follow_ups,
        recommended_next_action=next_action,
    )
