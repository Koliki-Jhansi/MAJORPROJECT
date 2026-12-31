"""Structured, evidence-based incident response playbooks for supported attack categories.

Playbooks provide investigation steps, mitigation recommendations, priority, and rationale
strictly bounded by available incident evidence and simulation-only execution.
"""

from typing import Any

PLAYBOOK_CATALOG: dict[str, dict[str, Any]] = {
    "DDoS": {
        "playbook_id": "PB-DDOS-01",
        "title": "Distributed Denial-of-Service (DDoS) Triage & Mitigation Playbook",
        "default_priority": "High",
        "rationale": (
            "Coordinated multi-source traffic floods can saturate bandwidth, firewall state tables, "
            "and application worker pools, degrading availability for legitimate users."
        ),
        "investigation_steps": [
            "Verify traffic volume spike, SYN/UDP/HTTP request rates, and source IP diversity in edge logs.",
            "Confirm whether target service latency, 503 errors, or connection-table exhaustion occurred.",
            "Distinguish distributed attack sources from legitimate CDN/proxy or load-balancer traffic.",
        ],
        "mitigation_recommendations": [
            "Enable upstream DDoS scrubbing and rate-limiting rules at the edge firewall or WAF.",
            "Apply SYN cookies / connection timeouts and filter malformed flood packets.",
            "Escalate high-severity repeated attacker prefixes for administrator-approved simulated blocking.",
        ],
    },
    "DoS": {
        "playbook_id": "PB-DOS-01",
        "title": "Single-Source Denial-of-Service (DoS) Containment Playbook",
        "default_priority": "High",
        "rationale": (
            "Single-source resource exhaustion (e.g., Slowloris, Hulk, GoldenEye) ties up server sockets, "
            "CPU, or memory from one or a few endpoints."
        ),
        "investigation_steps": [
            "Inspect web/application server socket states and per-IP active connection counts.",
            "Verify whether slow headers, oversized payloads, or expensive endpoints are targeted.",
            "Check historical repeat events for the observed source IP before containment.",
        ],
        "mitigation_recommendations": [
            "Enforce per-IP concurrent connection limits and aggressive request-header timeouts.",
            "Apply rate limiting on targeted endpoints and monitor worker pool recovery.",
            "Submit validated external offending IP for administrator-approved simulated blocking.",
        ],
    },
    "Brute Force": {
        "playbook_id": "PB-BF-01",
        "title": "Credential Brute Force & Password-Spraying Playbook",
        "default_priority": "Medium",
        "rationale": (
            "Repeated failed authentication attempts against SSH, FTP, RDP, or web login portals "
            "risk unauthorized account compromise."
        ),
        "investigation_steps": [
            "Correlate failed login counts, targeted usernames, and source IP in authentication logs.",
            "Check whether any successful authentication followed the failed login burst.",
            "Verify whether the targeted service is exposed externally without MFA.",
        ],
        "mitigation_recommendations": [
            "Enforce multi-factor authentication (MFA) and temporary account lockout thresholds.",
            "Apply login rate limiting and restrict SSH/RDP access to trusted VPN/bastion hosts.",
            "Rotate credentials immediately if any post-burst successful login is observed.",
        ],
    },
    "Web Attack – SQL Injection": {
        "playbook_id": "PB-WEB-SQLI-01",
        "title": "SQL Injection (SQLi) Investigation & Hardening Playbook",
        "default_priority": "High",
        "rationale": (
            "Crafted SQL payloads in form inputs, headers, or URL parameters can manipulate backend "
            "queries to bypass authentication or exfiltrate database records."
        ),
        "investigation_steps": [
            "Inspect HTTP request parameters, bodies, and WAF alerts for SQL operators or sleep payloads.",
            "Check database audit logs for syntax errors, schema queries, or unexpected full-table reads.",
            "Identify the vulnerable endpoint and verify whether sensitive records were returned.",
        ],
        "mitigation_recommendations": [
            "Replace dynamic SQL concatenation with parameterized queries / prepared statements.",
            "Enable strict WAF SQLi blocking rules and server-side input validation.",
            "Audit database account privileges and rotate exposed secrets if data access is suspected.",
        ],
    },
    "Web Attack – XSS": {
        "playbook_id": "PB-WEB-XSS-01",
        "title": "Cross-Site Scripting (XSS) Triage & Remediation Playbook",
        "default_priority": "Medium",
        "rationale": (
            "Injected client-side scripts execute in victim browsers and can steal session cookies, "
            "perform unauthorized actions, or trigger phishing redirects."
        ),
        "investigation_steps": [
            "Locate the reflected, stored, or DOM injection vector in HTTP logs and stored content.",
            "Determine whether the payload was persisted to shared views (comments, profiles, tickets).",
            "Check Content-Security-Policy (CSP) violation reports and affected user sessions.",
        ],
        "mitigation_recommendations": [
            "Apply context-aware HTML/JavaScript output encoding and sanitize stored user input.",
            "Enforce Content-Security-Policy (CSP) headers and HttpOnly/Secure/SameSite cookie flags.",
            "Purge persisted malicious script payloads and invalidate potentially exposed sessions.",
        ],
    },
    "Web Attack": {
        "playbook_id": "PB-WEB-01",
        "title": "Web Application Attack Triage Playbook",
        "default_priority": "Medium",
        "rationale": (
            "Suspicious HTTP payloads targeting web application inputs require inspection for SQLi, "
            "XSS, or authentication bypass attempts."
        ),
        "investigation_steps": [
            "Review HTTP URI, query parameters, POST payloads, and WAF signatures.",
            "Check backend application error logs and database logs for anomalous behavior.",
            "Confirm whether the targeted endpoint returned HTTP 200 or sensitive data.",
        ],
        "mitigation_recommendations": [
            "Enable WAF virtual patching and strict input validation on the targeted endpoint.",
            "Apply output encoding and parameterized database queries.",
            "Monitor source IP for follow-up exploitation attempts.",
        ],
    },
    "Port Scanning": {
        "playbook_id": "PB-SCAN-01",
        "title": "Network Reconnaissance & Port Scanning Playbook",
        "default_priority": "Medium",
        "rationale": (
            "Systematic probing of multiple destination ports maps exposed services and often "
            "precedes targeted exploitation."
        ),
        "investigation_steps": [
            "Identify which destination ports responded (SYN-ACK) versus rejected (RST).",
            "Verify whether any follow-up login or exploit traffic originated from the same source.",
            "Confirm whether the scanned host exposes unnecessary administrative or legacy ports.",
        ],
        "mitigation_recommendations": [
            "Close unused ports and restrict management services via firewall allowlists.",
            "Keep the scanning source IP under monitoring or rate-limiting rules.",
            "Verify patch levels on all exposed services discovered during the scan.",
        ],
    },
    "Botnet": {
        "playbook_id": "PB-BOT-01",
        "title": "Botnet & Command-and-Control (C2) Containment Playbook",
        "default_priority": "High",
        "rationale": (
            "Periodic outbound beaconing to C2 infrastructure indicates potential endpoint compromise "
            "and automated remote tasking."
        ),
        "investigation_steps": [
            "Inspect DNS queries, destination IPs, and periodic beacon intervals from the internal host.",
            "Check endpoint process trees, scheduled tasks, and startup persistence mechanisms.",
            "Correlate outbound C2 indicators with threat-intelligence feeds.",
        ],
        "mitigation_recommendations": [
            "Quarantine the suspected host in an approved endpoint isolation workflow.",
            "Block outbound C2 domains/IPs at the egress firewall/DNS resolver.",
            "Run full EDR/antivirus remediation and rotate host credentials.",
        ],
    },
    "Infiltration": {
        "playbook_id": "PB-INF-01",
        "title": "Internal Network Infiltration & Lateral Movement Playbook",
        "default_priority": "Critical",
        "rationale": (
            "Unauthorized internal access, privilege escalation, and lateral movement indicate an "
            "active foothold threatening sensitive data."
        ),
        "investigation_steps": [
            "Trace east-west SMB, WMI, RDP, WinRM, and SSH connections from the affected host.",
            "Audit privilege escalation events, Kerberos ticket anomalies, and accessed file shares.",
            "Identify all compromised user or service accounts involved in the lateral chain.",
        ],
        "mitigation_recommendations": [
            "Disable compromised accounts and revoke active sessions/tokens immediately.",
            "Segment affected internal subnets and preserve forensic memory/disk artifacts.",
            "Escalate to senior incident responders for full scope and exfiltration assessment.",
        ],
    },
    "Normal": {
        "playbook_id": "PB-BENIGN-01",
        "title": "Normal / Benign Activity Verification Playbook",
        "default_priority": "Low",
        "rationale": (
            "Traffic classified as BENIGN without corroborating IDS alerts requires no containment."
        ),
        "investigation_steps": [
            "Confirm no trusted external IDS alerts or anomalous follow-up events are attached.",
        ],
        "mitigation_recommendations": [
            "No containment action required; continue routine passive monitoring.",
        ],
    },
    "UNCERTAIN": {
        "playbook_id": "PB-UNCERTAIN-01",
        "title": "Uncertain / Conflicting Evidence Triage Playbook",
        "default_priority": "Medium",
        "rationale": (
            "Evidence is insufficient, low-coverage, or conflicting; automated containment must not "
            "proceed without analyst verification."
        ),
        "investigation_steps": [
            "Review raw telemetry, feature-coverage warnings, and any conflicting ML vs. IDS signals.",
            "Gather additional packet, firewall, or endpoint logs before classifying the event.",
        ],
        "mitigation_recommendations": [
            "Do not apply automated blocking on uncertain evidence.",
            "Route to an analyst/administrator for manual review and evidence correlation.",
        ],
    },
}

_CATEGORY_ALIASES = {
    "portscan": "Port Scanning",
    "port scanning": "Port Scanning",
    "bot": "Botnet",
    "botnet": "Botnet",
    "benign": "Normal",
    "normal": "Normal",
    "web attack - sql injection": "Web Attack – SQL Injection",
    "web attack – sql injection": "Web Attack – SQL Injection",
    "web attack - xss": "Web Attack – XSS",
    "web attack – xss": "Web Attack – XSS",
    "web attack - brute force": "Brute Force",
    "ftp-patator": "Brute Force",
    "ssh-patator": "Brute Force",
}


def get_response_playbook(
    attack_category: str | None,
    severity: str = "Medium",
    *,
    source_ip: str | None = None,
    ml_confidence: float | None = None,
    is_malicious: bool | None = True,
    low_feature_coverage: bool = False,
    ml_ids_conflict: bool = False,
) -> dict[str, Any]:
    """Build a structured, evidence-grounded response playbook for an incident."""
    raw_cat = str(attack_category or "").strip()
    if is_malicious is False and not ml_ids_conflict:
        canonical = "Normal"
    elif ml_ids_conflict or raw_cat.upper() == "UNCERTAIN":
        canonical = "UNCERTAIN"
    else:
        canonical = PLAYBOOK_CATALOG.get(raw_cat) and raw_cat or _CATEGORY_ALIASES.get(raw_cat.lower(), raw_cat)

    template = PLAYBOOK_CATALOG.get(canonical) or PLAYBOOK_CATALOG["Web Attack"] if "web" in canonical.lower() else PLAYBOOK_CATALOG.get(canonical, PLAYBOOK_CATALOG["UNCERTAIN"])

    clean_ip = str(source_ip or "").strip()
    has_valid_ip = bool(
        clean_ip and clean_ip.lower() not in {"0.0.0.0", "::", "nan", "none", "null", "not available"}
    )

    evidence_basis: list[str] = []
    if is_malicious is True:
        conf_txt = f" ({ml_confidence:.1%} model confidence)" if ml_confidence is not None else ""
        evidence_basis.append(f"ML model prediction: '{raw_cat or canonical}'{conf_txt} — inferred, not confirmed.")
    elif is_malicious is False:
        evidence_basis.append("ML model predicted BENIGN traffic.")
    if ml_ids_conflict:
        evidence_basis.append("Conflicting evidence: ML predicted BENIGN while a trusted IDS alert was present.")
    if low_feature_coverage:
        evidence_basis.append("Partial ML feature coverage (<50%); missing features were median-imputed.")
    if has_valid_ip:
        evidence_basis.append(f"Observed source IP telemetry: {clean_ip}.")
    else:
        evidence_basis.append("Observed source IP is unavailable; IP-specific blocking is excluded.")

    mitigations = list(template["mitigation_recommendations"])
    if not has_valid_ip:
        mitigations = [m for m in mitigations if "block" not in m.lower()] or [
            "Focus on host/service-level investigation because source IP telemetry is unavailable."
        ]

    priority = severity if severity in {"Low", "Medium", "High", "Critical"} else template["default_priority"]

    return {
        "playbook_id": template["playbook_id"],
        "title": template["title"],
        "attack_category": raw_cat or canonical,
        "priority": priority,
        "rationale": template["rationale"],
        "investigation_steps": list(template["investigation_steps"]),
        "mitigation_recommendations": mitigations,
        "evidence_basis": evidence_basis,
        "simulation_only": True,
        "simulation_disclaimer": (
            "Playbook actions are advisory and executed strictly in simulation mode; no live firewall or OS changes occur."
        ),
    }
