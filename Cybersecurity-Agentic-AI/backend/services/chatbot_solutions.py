"""Actionable, incident-specific security recommendations for chatbot users."""

from __future__ import annotations

from typing import Any

from services.chatbot_extractor import StructuredIncidentExtraction

SOLUTION_TEMPLATES: dict[str, dict[str, Any]] = {
    "Financial Account Compromise / Unauthorized Transaction": {
        "immediate_actions": [
            "Stay calm and contact your bank right away using the official phone number on your card or inside your banking app so they can freeze your card or account and stop new transfers.",
            "If you can still sign in, change your banking password and your email password from a safe, trusted device to lock out anyone else.",
            "Sign out of all other devices in your account settings and turn on two-step verification (a one-time code sent to your phone or app) to add extra protection.",
        ],
        "why_necessary": "Acting quickly helps your bank stop any further transfers and protects your account while they check what happened.",
        "investigation_steps": [
            "Look through your recent bank statements and transfer list inside your official banking app to note any payments you do not recognize.",
            "Check your email and account settings for any unfamiliar login alerts or changed phone numbers so you can share them with your bank and IT team.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Use a different, strong password for your bank and your main email, and keep two-step verification turned on.",
            "Only open your bank through its official app or by typing the website address yourself, never from unexpected text or email links.",
        ],
    },
    "Suspicious Login / Possible Account Takeover": {
        "immediate_actions": [
            "Try signing in to see if you still have access. If you are locked out, use the service's official account recovery page or ask your IT team for help right away.",
            "If you can still sign in, change your password immediately from a safe device so nobody else can keep using your account.",
            "Sign out of all other sessions in your account security settings and turn on two-step verification (a one-time code sent to your phone or app) to block future unauthorized logins.",
        ],
        "why_necessary": "When a password is changed without your permission, someone else may have gotten into your account. Securing your login quickly helps protect your personal data and messages.",
        "investigation_steps": [
            "Check your account's recent sign-in activity list to see if there are logins from unfamiliar devices or locations.",
            "Look at your email forwarding rules and recovery phone/email settings to make sure nothing was added without your knowledge.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Turn on two-step verification on all important accounts so a password alone is never enough to sign in.",
            "Use a unique password for each account so one leaked password cannot affect your other accounts.",
        ],
    },
    "Suspicious Login": {
        "immediate_actions": [
            "Change your account password right away from a safe, trusted device so anyone who guessed or stole your old password is locked out.",
            "Choose 'Sign out of all devices' in your account settings to end any active sessions you do not recognize.",
            "Turn on two-step verification (a one-time code sent to your phone or app) so future sign-ins require your approval.",
        ],
        "why_necessary": "Taking these steps right away cuts off any unwanted access and keeps your account safe while your IT team checks the login details.",
        "investigation_steps": [
            "Review your recent login history for any unfamiliar devices, locations, or times you were not using your account.",
            "Check your account settings to make sure your recovery email, phone number, and email forwarding rules still look right.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Keep two-step verification turned on for your email and work accounts.",
            "Use a separate, hard-to-guess password for each website or app.",
        ],
    },
    "Phishing": {
        "immediate_actions": [
            "Don't click any links, open any attachments, or reply to the message—this keeps your passwords and computer safe.",
            "Check the sender's email address carefully. If the address looks unfamiliar or suspicious, don't open any links. Ask your IT team to check the email safely.",
            "If you already clicked a link or typed your password, change that password right away from a safe device and let your IT team know immediately.",
        ],
        "why_necessary": "Fake emails and messages are designed to trick people into sharing passwords or downloading harmful files. Reporting it early also helps protect your coworkers.",
        "investigation_steps": [
            "Take a screenshot or forward the suspicious message to your IT security team so they can check it safely without putting anyone at risk.",
            "Let your team know if you entered any login details so they can help secure your account.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "If an email asks for your password or urgent payment, double-check by calling the person or opening the official website yourself.",
            "Look closely at sender addresses before clicking links, especially on unexpected or urgent messages.",
        ],
    },
    "Ransomware": {
        "immediate_actions": [
            "Don't panic and don't pay any ransom demand—paying does not guarantee your files will come back.",
            "Disconnect the computer from Wi-Fi and unplug the network cable right away so the problem cannot spread to other computers or shared folders.",
            "Leave the computer turned on unless your IT team tells you otherwise, and contact IT security immediately for help recovering your files safely.",
        ],
        "why_necessary": "Ransomware locks files and tries to spread across connected computers. Disconnecting from the network stops it from spreading while preserving clues for your IT team.",
        "investigation_steps": [
            "Write down or take a photo of any message on the screen without clicking buttons inside it.",
            "Tell your IT team which shared folders or USB drives were connected so they can check your backups.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Keep regular backups of important files on a separate drive or cloud backup that stays disconnected when not in use.",
            "Keep your computer and antivirus software up to date, and avoid opening unexpected email attachments.",
        ],
    },
    "Malware Suspicion": {
        "immediate_actions": [
            "Disconnect the device from Wi-Fi or your office network right away so any harmful software cannot spread or send your data out.",
            "Stop typing passwords, banking details, or private information on this device until it has been checked.",
            "Contact your IT or security team right away so they can scan and clean the device safely.",
        ],
        "why_necessary": "Malware is harmful software (like a virus) that can slow down your computer, steal passwords, or spread to other devices. Disconnecting early limits the damage.",
        "investigation_steps": [
            "Run a full scan with your approved antivirus tool if your IT team advises it, and note any unusual pop-ups or newly installed programs.",
            "Let your IT team know what you downloaded or clicked shortly before the issue started.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Keep your operating system, web browser, and antivirus software updated.",
            "Only download apps and files from trusted, official sources.",
        ],
    },
    "DDoS": {
        "immediate_actions": [
            "Let your network or IT team know right away so they can turn on traffic filtering to block the flood of fake requests.",
            "Avoid repeatedly refreshing the website or restarting the server unless your IT team asks you to, as that can add extra load.",
        ],
        "why_necessary": "A DDoS (Distributed Denial of Service) happens when a huge flood of fake traffic overwhelms a website or server, making it slow or unreachable for real users.",
        "investigation_steps": [
            "Your IT team can check website and server traffic logs to separate normal visitors from the sudden flood of automated requests.",
            "Note the exact time the slowdown started and which pages or services stopped responding.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Use website traffic-protection and rate-limiting services that automatically filter out sudden floods of fake visitors.",
        ],
    },
    "Brute Force": {
        "immediate_actions": [
            "Make sure two-step verification (a one-time code sent to your phone or app) is turned on for the account so guessing the password alone won't work.",
            "Let your IT administrator know right away so they can slow down or temporarily block repeated failed login attempts.",
        ],
        "why_necessary": "A brute force attempt means someone (or an automated program) is trying many passwords in a row to guess their way in. Slowing down retries and using two-step verification stops them.",
        "investigation_steps": [
            "Ask your IT team to check the login logs to confirm whether all of the guessed attempts failed or if any succeeded.",
            "If your password is simple or reused on other sites, change it to a longer, unique password.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Use long, unique passwords and two-step verification on all login pages.",
            "Limit how many wrong password attempts are allowed before a short waiting period.",
        ],
    },
    "SQL Injection": {
        "immediate_actions": [
            "Report the affected webpage or form to your IT or website team right away so they can add a protective filter.",
            "Do not delete or manually edit database records until your team has saved the logs.",
        ],
        "why_necessary": "This happens when someone types special database commands into a website box (like a search or login box) to try to read or change private data.",
        "investigation_steps": [
            "Your IT team should check website and database logs to see what was typed into the form and whether any private data was viewed.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Make sure website forms safely separate user input from database commands and validate all fields.",
        ],
    },
    "XSS": {
        "immediate_actions": [
            "Report the affected webpage, comment, or input field to your IT or website team right away so they can remove the unsafe script.",
            "Ask users to sign out and sign back in if there is a chance their login session was affected.",
        ],
        "why_necessary": "Cross-site scripting (XSS) happens when someone hides harmful code inside a webpage or comment so it runs in other visitors' browsers.",
        "investigation_steps": [
            "Your IT team can check recent comments, posts, and website logs to find and remove the hidden script.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Clean and safely encode anything users type into comments or forms before showing it on a webpage.",
        ],
    },
    "Port Scan": {
        "immediate_actions": [
            "Ask your IT or network team to check which network doors (ports) are open on the computer or server and close any that are not needed.",
            "Keep an eye out for any unusual login attempts right after the scan.",
        ],
        "why_necessary": "A port scan is like someone walking down a hallway checking which doors are unlocked. Closing unused services makes it much harder for anyone to break in.",
        "investigation_steps": [
            "Your IT team can check firewall logs to see if the scan was just checking for open services or was followed by login attempts.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Only keep necessary services open to the internet and protect remote-access tools behind a secure VPN.",
        ],
    },
    "Infiltration": {
        "immediate_actions": [
            "Contact your IT security team right away so they can disable any affected accounts and sign out suspicious sessions.",
            "Do not turn off or wipe the computer before your IT team reviews it, so important clues are not lost.",
        ],
        "why_necessary": "When someone gains unauthorized access inside a network, they may try to move to other computers or view private files. Quick action helps contain them.",
        "investigation_steps": [
            "Your IT team can review internal login logs and file-access records to see which systems were touched.",
        ],
        "admin_assistance_required": True,
        "preventive_measures": [
            "Give each user access only to the files and systems they actually need, and require two-step verification for all internal logins.",
        ],
    },
}


def build_chatbot_solution(
    extraction: StructuredIncidentExtraction,
    priority_info: dict[str, Any],
) -> dict[str, Any]:
    """Generate incident-specific, priority-aware recommendations without real containment."""
    inc_type = extraction.incident_type
    priority = priority_info["priority"]

    if extraction.intent == "password_recovery":
        return {
            "immediate_actions": [
                "If using a Microsoft Account on Windows, select 'I forgot my password' on the sign-in screen or reset it from another device at account.live.com/password/reset.",
                "If using a Windows local account, use the password reset link/security questions on the sign-in screen or sign in with another administrator account on the device.",
                "If using macOS, use 'Reset Password' via your Apple ID or FileVault recovery key in macOS Recovery; on Linux, use recovery mode if you are the device owner.",
            ],
            "why_necessary": "This is an account/device recovery issue rather than a cybersecurity attack; using official OS/account recovery flows restores access safely without data loss.",
            "investigation_steps": [
                "Confirm whether the device uses Windows, macOS, or Linux, and whether the login is a local account or an online/work account.",
                "If this is a company-managed laptop, contact your IT Helpdesk for a BitLocker/FileVault or domain password reset.",
            ],
            "admin_assistance_required": False,
            "admin_escalation_reason": "Optional: contact IT Helpdesk only if this is a corporate-managed device or local admin access is unavailable.",
            "preventive_measures": [
                "Back up recovery keys (BitLocker / FileVault) in a secure location.",
                "Configure secondary recovery email/phone and a password manager.",
            ],
        }

    if extraction.intent == "pin_recovery":
        return {
            "immediate_actions": [
                "On Windows, select 'I forgot my PIN' below the PIN box on the sign-in screen and verify your Microsoft/work account identity to set a new PIN.",
                "If the PIN option is unavailable, click 'Sign-in options' and sign in using your account password instead.",
            ],
            "why_necessary": "Windows Hello PINs are tied to the device TPM and can be reset safely using your underlying Microsoft or domain account credentials.",
            "investigation_steps": [
                "Verify you have internet connectivity if resetting a Microsoft or Entra ID/work account PIN.",
            ],
            "admin_assistance_required": False,
            "admin_escalation_reason": "Optional: contact IT Helpdesk only if Sign-in options are restricted by corporate policy.",
            "preventive_measures": [
                "Keep your underlying account password accessible in an approved password manager.",
            ],
        }

    if extraction.intent == "account_access_help":
        return {
            "immediate_actions": [
                "Wait for any temporary lockout timer (typically 15–30 minutes) before retrying, and verify Caps Lock/keyboard layout.",
                "Use the official 'Forgot password / Unlock account' self-service portal for your service.",
            ],
            "why_necessary": "Repeated failed attempts can trigger automatic temporary lockouts; using official self-service recovery avoids extending the lockout.",
            "investigation_steps": [
                "Check the exact error message displayed on the login screen.",
            ],
            "admin_assistance_required": False,
            "admin_escalation_reason": "Optional: contact IT Helpdesk if the account remains locked after self-service recovery.",
            "preventive_measures": [
                "Use a password manager to avoid mistyped passwords and lockouts.",
            ],
        }

    if extraction.intent in {"wifi_troubleshooting", "internet_connectivity_help"}:
        return {
            "immediate_actions": [
                "Toggle Wi-Fi off and back on, or restart your router/modem and check if other devices have internet access.",
                "Run your OS network troubleshooter and check whether a VPN or proxy is blocking traffic.",
                "Verify DNS settings (try switching to automatic DHCP or renewing your IP lease with 'ipconfig /release' and 'ipconfig /renew' on Windows).",
            ],
            "why_necessary": "Wi-Fi association without internet access is commonly caused by a local DHCP/DNS stall, router WAN drop, or misconfigured VPN rather than a cyberattack.",
            "investigation_steps": [
                "Test whether websites load by IP or only fail by domain name (DNS), and check whether other devices on the same Wi-Fi work.",
            ],
            "admin_assistance_required": False,
            "admin_escalation_reason": "Optional: contact network/IT support only if all devices on an office network lose internet.",
            "preventive_measures": [
                "Keep Wi-Fi adapter drivers and router firmware updated.",
            ],
        }

    if extraction.intent == "general_technical_support":
        return {
            "immediate_actions": [
                "Save open work, restart the device or affected application, and check for pending OS/driver updates.",
            ],
            "why_necessary": "Ordinary hardware, driver, or application glitches are resolved safely through standard troubleshooting without security containment.",
            "investigation_steps": [
                "Check system resource usage and recent OS/application update logs.",
            ],
            "admin_assistance_required": False,
            "admin_escalation_reason": "Optional: contact IT Helpdesk if hardware diagnostics or admin privileges are needed.",
            "preventive_measures": ["Maintain regular backups and keep drivers updated."],
        }

    if extraction.intent == "general_cybersecurity_question" and inc_type == "General Cybersecurity Question":
        if "password" in extraction.normalized_description.lower():
            return {
                "immediate_actions": [
                    "Use a unique passphrase of at least 12–16 characters mixing words, numbers, and symbols for every account.",
                    "Store passwords in a reputable password manager and enable Multi-Factor Authentication (MFA).",
                ],
                "why_necessary": "Unique, long passwords paired with MFA prevent credential-stuffing and brute-force account takeovers.",
                "investigation_steps": ["No incident investigation required."],
                "admin_assistance_required": False,
                "admin_escalation_reason": None,
                "preventive_measures": ["Never reuse passwords across personal and work accounts."],
            }
        return {
            "immediate_actions": [
                "No incident response action is required; feel free to ask specific follow-up questions about security concepts or best practices.",
            ],
            "why_necessary": "Your message appears to be a general informational question rather than an active security incident.",
            "investigation_steps": ["No investigation required."],
            "admin_assistance_required": False,
            "admin_escalation_reason": None,
            "preventive_measures": ["Enable MFA and keep systems patched as standard security hygiene."],
        }

    if inc_type == "Normal / Non-Threat":
        return {
            "immediate_actions": ["No containment action is required; activity appears authorized."],
            "why_necessary": "No malicious indicators were detected in your description.",
            "investigation_steps": ["Continue standard monitoring and log retention."],
            "admin_assistance_required": False,
            "admin_escalation_reason": None,
            "preventive_measures": ["Follow normal password hygiene and software update schedules."],
        }

    if inc_type == "Uncertain" or extraction.evidence_availability == "insufficient":
        return {
            "immediate_actions": [
                "Do not take destructive action yet; preserve any screenshots, email headers, or log timestamps.",
                "Answer the follow-up questions below or contact the security desk if urgent disruption is occurring.",
            ],
            "why_necessary": "Available details are insufficient or ambiguous; targeted verification prevents both missed threats and unnecessary disruption.",
            "investigation_steps": [
                "Confirm the affected system/account, exact time of occurrence, and observed error or alert.",
            ],
            "admin_assistance_required": True,
            "admin_escalation_reason": "Analyst verification recommended due to insufficient or uncertain incident details.",
            "preventive_measures": ["Report suspicious activity promptly with affected host/account details."],
        }

    tpl_key = inc_type
    if inc_type == "Malware Suspicion" and any(
        w in extraction.normalized_description.lower() for w in ("ransomware", "ransom", "encrypted")
    ):
        tpl_key = "Ransomware"
    tpl = SOLUTION_TEMPLATES.get(tpl_key) or SOLUTION_TEMPLATES["Malware Suspicion"]
    asset_note = f" on {extraction.affected_asset}" if extraction.affected_asset else ""
    ip_note = f" (source IP {extraction.source_ip})" if extraction.source_ip else ""

    return {
        "immediate_actions": list(tpl["immediate_actions"]),
        "why_necessary": f"{tpl['why_necessary']} (Assessed {priority} priority{asset_note}{ip_note}.)",
        "investigation_steps": list(tpl["investigation_steps"]),
        "admin_assistance_required": bool(tpl["admin_assistance_required"] or priority in {"Critical", "High"}),
        "admin_escalation_reason": (
            f"{priority} priority {inc_type} requires administrator review and approval before any containment simulation."
        ),
        "preventive_measures": list(tpl["preventive_measures"]),
    }
