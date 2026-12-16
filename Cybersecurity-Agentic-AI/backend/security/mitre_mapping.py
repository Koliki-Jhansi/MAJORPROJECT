"""MITRE ATT&CK tactic and technique mapping for detected cyberattack categories."""

from typing import Any

MITRE_ATTACK_CATALOG: dict[str, dict[str, Any]] = {
    "DDoS": {
        "tactics": ["Impact"],
        "techniques": [
            {
                "id": "T1498",
                "name": "Network Denial of Service",
                "tactic": "Impact",
                "url": "https://attack.mitre.org/techniques/T1498/",
                "description": "High-volume distributed traffic flooding intended to degrade network availability.",
            },
            {
                "id": "T1498.001",
                "name": "Direct Network Flood",
                "tactic": "Impact",
                "url": "https://attack.mitre.org/techniques/T1498/001/",
                "description": "Flooding target services with excessive packets or connection requests.",
            },
        ],
    },
    "DoS": {
        "tactics": ["Impact"],
        "techniques": [
            {
                "id": "T1499",
                "name": "Endpoint Denial of Service",
                "tactic": "Impact",
                "url": "https://attack.mitre.org/techniques/T1499/",
                "description": "Exhausting target application or service resources to cause unresponsiveness.",
            }
        ],
    },
    "Brute Force": {
        "tactics": ["Credential Access"],
        "techniques": [
            {
                "id": "T1110",
                "name": "Brute Force",
                "tactic": "Credential Access",
                "url": "https://attack.mitre.org/techniques/T1110/",
                "description": "Repeated authentication attempts against SSH, FTP, or web login services.",
            }
        ],
    },
    "Port Scanning": {
        "tactics": ["Discovery"],
        "techniques": [
            {
                "id": "T1046",
                "name": "Network Service Discovery",
                "tactic": "Discovery",
                "url": "https://attack.mitre.org/techniques/T1046/",
                "description": "Probing multiple destination ports or hosts to enumerate listening services.",
            }
        ],
    },
    "Web Attack": {
        "tactics": ["Initial Access"],
        "techniques": [
            {
                "id": "T1190",
                "name": "Exploit Public-Facing Application",
                "tactic": "Initial Access",
                "url": "https://attack.mitre.org/techniques/T1190/",
                "description": "Attempting SQL injection, XSS, or brute-force exploitation against web endpoints.",
            }
        ],
    },
    "Botnet": {
        "tactics": ["Command and Control"],
        "techniques": [
            {
                "id": "T1071",
                "name": "Application Layer Protocol",
                "tactic": "Command and Control",
                "url": "https://attack.mitre.org/techniques/T1071/",
                "description": "Automated periodic C2 communications disguised over standard application protocols.",
            }
        ],
    },
    "Infiltration": {
        "tactics": ["Lateral Movement", "Exfiltration"],
        "techniques": [
            {
                "id": "T1041",
                "name": "Exfiltration Over C2 Channel",
                "tactic": "Exfiltration",
                "url": "https://attack.mitre.org/techniques/T1041/",
                "description": "Unauthorized internal probing or data transfer following initial compromise.",
            }
        ],
    },
    "Exploits": {
        "tactics": ["Execution", "Initial Access"],
        "techniques": [
            {
                "id": "T1203",
                "name": "Exploitation for Client Execution",
                "tactic": "Execution",
                "url": "https://attack.mitre.org/techniques/T1203/",
                "description": "Exploiting software vulnerabilities during network communication.",
            }
        ],
    },
}


def _annotate_suggested_mapping(attack_category: str, mapping: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of a category-based mapping explicitly marked as a suggested heuristic."""
    annotated_techniques = [
        {
            **tech,
            "confidence": "suggested",
            "basis": "category_heuristic",
        }
        for tech in mapping.get("techniques", [])
    ]
    return {
        "tactics": list(mapping.get("tactics", [])),
        "techniques": annotated_techniques,
        "mapping_type": "suggested_category_mapping",
        "is_confirmed_behavior": False,
        "mapping_basis": (
            f"Static category-based suggestion derived from ML attack category '{attack_category}'."
        ),
        "disclaimer": (
            "Suggested MITRE ATT&CK mapping based on predicted attack category only; "
            "not confirmed adversary behavior and requires analyst verification."
        ),
    }


def map_attack_to_mitre(attack_category: str) -> dict[str, Any]:
    """Return suggested MITRE ATT&CK tactics and techniques for a normalized attack category."""
    if attack_category in MITRE_ATTACK_CATALOG:
        return _annotate_suggested_mapping(attack_category, MITRE_ATTACK_CATALOG[attack_category])

    for key, mapping in MITRE_ATTACK_CATALOG.items():
        if key.lower() in attack_category.lower():
            return _annotate_suggested_mapping(attack_category, mapping)

    return {
        "tactics": ["Unmapped"],
        "techniques": [],
        "mapping_type": "suggested_category_mapping",
        "is_confirmed_behavior": False,
        "mapping_basis": (
            f"No static MITRE category rule matched predicted attack category '{attack_category}'."
        ),
        "disclaimer": (
            "No suggested MITRE ATT&CK mapping available; category-based suggestions are never confirmed behavior."
        ),
    }
