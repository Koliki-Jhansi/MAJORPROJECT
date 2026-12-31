"""Reproducible Phase 1 Multilingual Cybersecurity Chatbot Benchmark Dataset Generator.

Generates 400 independently labelled synthetic test cases (100 English, 100 Telugu,
100 Hindi, 100 Tamil) across 12 cybersecurity and technical-support categories.
Fixed random seed (42) ensures full reproducibility.

NOTE: All samples are synthetic benchmark cases authored from realistic user
descriptions and labelled independently prior to chatbot evaluation. They are
NOT real-world production user reports.
"""

from __future__ import annotations

import json
from pathlib import Path
import random
from typing import Any

SEED = 42
OUTPUT_DIR = Path(__file__).resolve().parent
DATASET_PATH = OUTPUT_DIR / "benchmark_dataset.json"

CATEGORIES: list[str] = [
    "Phishing",
    "Brute Force",
    "Suspicious Login",
    "Account Takeover",
    "Ransomware",
    "Malware",
    "DDoS",
    "Financial Fraud",
    "Port Scanning",
    "General Technical Support",
    "Wi-Fi Troubleshooting",
    "Ambiguous / Uncertain",
]

# 8 samples x 8 categories + 9 samples x 4 categories = 100 samples per language
CATEGORY_QUOTAS: dict[str, int] = {
    "Phishing": 9,
    "Brute Force": 9,
    "Suspicious Login": 9,
    "Account Takeover": 9,
    "Ransomware": 8,
    "Malware": 8,
    "DDoS": 8,
    "Financial Fraud": 8,
    "Port Scanning": 8,
    "General Technical Support": 8,
    "Wi-Fi Troubleshooting": 8,
    "Ambiguous / Uncertain": 8,
}

# Ground-truth metadata per benchmark category
CATEGORY_GROUND_TRUTH: dict[str, dict[str, Any]] = {
    "Phishing": {
        "expected_intent": "security_incident_report",
        "expected_priority": "Medium",
        "expected_affected_asset": "Email Account / Mail Service",
        "expected_incident_created": True,
    },
    "Brute Force": {
        "expected_intent": "security_incident_report",
        "expected_priority": "High",
        "expected_affected_asset": "Authentication / Login Portal",
        "expected_incident_created": True,
    },
    "Suspicious Login": {
        "expected_intent": "security_incident_report",
        "expected_priority": "Medium",
        "expected_affected_asset": "Email Account / Mail Service",
        "expected_incident_created": True,
    },
    "Account Takeover": {
        "expected_intent": "security_incident_report",
        "expected_priority": "Medium",
        "expected_affected_asset": None,
        "expected_incident_created": True,
    },
    "Ransomware": {
        "expected_intent": "security_incident_report",
        "expected_priority": "High",
        "expected_affected_asset": "User Endpoint / Workstation",
        "expected_incident_created": True,
    },
    "Malware": {
        "expected_intent": "security_incident_report",
        "expected_priority": "Medium",
        "expected_affected_asset": "User Endpoint / Workstation",
        "expected_incident_created": True,
    },
    "DDoS": {
        "expected_intent": "security_incident_report",
        "expected_priority": "Critical",
        "expected_affected_asset": "Web Application / Server",
        "expected_incident_created": True,
    },
    "Financial Fraud": {
        "expected_intent": "security_incident_report",
        "expected_priority": "High",
        "expected_affected_asset": "Banking / Financial Account",
        "expected_incident_created": True,
    },
    "Port Scanning": {
        "expected_intent": "security_incident_report",
        "expected_priority": "Low",
        "expected_affected_asset": "Internal Network / Server",
        "expected_incident_created": True,
    },
    "General Technical Support": {
        "expected_intent": "general_technical_support",
        "expected_priority": "Not Applicable",
        "expected_affected_asset": "User Endpoint / Workstation",
        "expected_incident_created": False,
    },
    "Wi-Fi Troubleshooting": {
        "expected_intent": "wifi_troubleshooting",
        "expected_priority": "Not Applicable",
        "expected_affected_asset": "User Endpoint / Workstation",
        "expected_incident_created": False,
    },
    "Ambiguous / Uncertain": {
        "expected_intent": "uncertain",
        "expected_priority": "Medium",
        "expected_affected_asset": None,
        "expected_incident_created": False,
    },
}

TEMPLATES: dict[str, dict[str, list[tuple[str, dict[str, Any]]]]] = {
    "en": {
        "Phishing": [
            ("I received a fake email asking me to click link and verify my corporate email password.", {}),
            ("Got a phishing message pretending to be HR with a suspicious link in my inbox.", {}),
            ("Someone sent a spoofed email to my outlook claiming my account expires unless I click link.", {}),
            ("Is this email real? It has a suspicious link asking for my gmail login details.", {}),
            ("A phishing email landed in my inbox asking me to reset my bank login via a link.", {"expected_affected_asset": "Email Account / Mail Service"}),
            ("I almost clicked a credential harvest link in a fake email from payroll.", {"expected_affected_asset": None}),
            ("Coworker forwarded a phising email with a weird attachment and login link.", {"expected_affected_asset": None}),
            ("Received a spoofed email saying my mailbox is full and asking me to sign in.", {"expected_affected_asset": "Email Account / Mail Service"}),
            ("Urgent fake email in my inbox telling me to confirm my password immediately.", {}),
        ],
        "Brute Force": [
            ("Our login portal is seeing hundreds of failed login attempts right now.", {"expected_priority": "Critical"}),
            ("Someone is running password guessing against our auth server.", {"expected_priority": "High"}),
            ("Repeated login failures on the sso portal from multiple automated scripts.", {"expected_priority": "High"}),
            ("Possible brute force attack hitting our login portal with credential stuffing.", {"expected_priority": "High"}),
            ("We noticed repeated password guessing attempts on employee accounts on the login portal.", {"expected_priority": "High"}),
            ("Multiple failed attempts every second against our active directory login portal.", {"expected_priority": "High"}),
            ("Bruteforce failed login alerts firing nonstop on the authentication portal.", {"expected_priority": "High"}),
            ("Automated brute force password guessing targeting our admin login portal.", {"expected_priority": "Critical"}),
            ("Seeing repeated failed login attempts against our login portal since morning.", {"expected_priority": "High"}),
        ],
        "Suspicious Login": [
            ("Someone logged into my email from an unknown location last night.", {}),
            ("I got an alert about an unrecognized login to my gmail account.", {}),
            ("There was a suspicious login on my outlook from another country.", {}),
            ("Unauthorized login detected on my email inbox from a device I do not own.", {}),
            ("Impossible travel alert: unknown login to my corporate email ten minutes ago.", {}),
            ("My inbox shows a foreign login from an unfamiliar city.", {}),
            ("Someone logged into my account from an unknown location at 3 AM.", {"expected_affected_asset": None}),
            ("I see a suspicious login alert on my laptop email client.", {"expected_affected_asset": "Email Account / Mail Service"}),
            ("Unrecognized login notification appeared for my work email.", {}),
        ],
        "Account Takeover": [
            ("Someone changed my password without permission.", {}),
            ("My account password was changed without my permission and I am locked out.", {"expected_priority": "High"}),
            ("I think this is an account takeover because my password was changed and I cannot access it.", {"expected_priority": "High"}),
            ("Someone changed my password without permission on my email.", {"expected_affected_asset": "Email Account / Mail Service"}),
            ("Unauthorized password change happened while I was asleep.", {}),
            ("My hijacked account had its password changed without permission.", {}),
            ("Someone changed my password without permission and I cannot access my corporate inbox.", {"expected_priority": "High", "expected_affected_asset": "Email Account / Mail Service"}),
            ("Password was changed without permission; I am locked out of my laptop account.", {"expected_priority": "High", "expected_affected_asset": "User Endpoint / Workstation"}),
            ("Someone took over my account and changed my password.", {}),
        ],
        "Ransomware": [
            ("My laptop files are encrypted by ransomware demanding payment right now.", {"expected_priority": "Critical"}),
            ("A ransom note popped up on my workstation locking all documents.", {"expected_priority": "Critical"}),
            ("All files on my desktop suddenly got encrypted with a ransomware message.", {"expected_priority": "Critical"}),
            ("Help! Ransomware infected my pc and locked our shared folder.", {"expected_priority": "Critical"}),
            ("My computer shows a ransomware screen asking for bitcoin to unlock files.", {"expected_priority": "High"}),
            ("Workstation files appear encrypted and a ransom text file appeared.", {"expected_priority": "Critical"}),
            ("Ransomware alert triggered on my endpoint after opening a document.", {"expected_priority": "High"}),
            ("My pc is locked by ransomware and I cannot access any files.", {"expected_priority": "Critical"}),
        ],
        "Malware": [
            ("My laptop seems infected with malware and keeps opening strange popups.", {}),
            ("Antivirus found a trojan virus on my workstation.", {}),
            ("I think my desktop has malware because unknown programs start by themselves.", {}),
            ("Possible worm or malware infection slowing down my pc.", {}),
            ("My endpoint is acting strange after installing a file, might be a virus.", {}),
            ("Security scan flagged malware communicating with a c2 server on my laptop.", {"expected_priority": "High"}),
            ("Strange background processes on my computer look like malware.", {}),
            ("Downloaded an attachment and now my workstation has a virus alert.", {}),
        ],
        "DDoS": [
            ("Our public website is down right now because of a DDoS flood of excessive traffic.", {"expected_priority": "Critical"}),
            ("Server down on our web app due to a distributed denial of service attack.", {"expected_priority": "Critical"}),
            ("Website unavailable for customers right now; huge traffic flood hitting our web server.", {"expected_priority": "Critical"}),
            ("Our api gateway is experiencing a DDoS attack and is currently unreachable.", {"expected_priority": "Critical"}),
            ("Massive flood of requests making our public website unavailable.", {"expected_priority": "Critical"}),
            ("Web application is overloaded by a DDoS flood from thousands of sources.", {"expected_priority": "High"}),
            ("Our website is server down during an ongoing DDoS traffic flood.", {"expected_priority": "Critical"}),
            ("Distributed denial traffic is overwhelming our web app right now.", {"expected_priority": "Critical"}),
        ],
        "Financial Fraud": [
            ("I noticed transactions I did not make on my account.", {}),
            ("There are unknown bank transactions on my profile.", {}),
            ("Someone had money transferred without my permission.", {}),
            ("Unauthorized transactions appeared on my bank account this morning.", {}),
            ("I see unknown transactions and money transferred without my permission right now.", {"expected_priority": "Critical"}),
            ("My checking account shows fraudulent transactions I did not authorize.", {}),
            ("Unknown bank transactions are ongoing and I am locked out of my bank account.", {"expected_priority": "Critical"}),
            ("Unrecognized transactions showed up on my savings account.", {}),
        ],
        "Port Scanning": [
            ("Firewall shows a port scan probing ports on our internal server.", {}),
            ("Someone is probing open ports across our corporate network.", {}),
            ("Detected a portscan checking multiple ports on the intranet server.", {}),
            ("Repeated port scan attempts against our server from an unfamiliar host.", {}),
            ("An external machine is probing ports on our internal network.", {}),
            ("Logs show systematic port scan activity targeting open ports on our server.", {}),
            ("Our server recorded a portscan probing ports 22, 80, and 443.", {}),
            ("Network monitor flagged port scanning on the corporate network.", {}),
        ],
        "General Technical Support": [
            ("My laptop is running very slow after the latest Windows update.", {}),
            ("My desktop screen keeps flickering whenever I open a browser.", {}),
            ("The printer won't connect to my workstation.", {"expected_priority": "Not Applicable"}),
            ("My laptop battery drains very fast and the fan is loud.", {}),
            ("Audio is not working on my pc after restarting.", {}),
            ("My workstation application keeps crashing when I export a PDF.", {}),
            ("External monitor is not detected by my laptop.", {}),
            ("Keyboard keys on my computer are typing the wrong characters.", {}),
        ],
        "Wi-Fi Troubleshooting": [
            ("My laptop is connected to Wi-Fi, but I cannot access the internet.", {}),
            ("Wi-Fi is connected on my pc, yet no websites load.", {}),
            ("My workstation Wi-Fi keeps disconnecting every few minutes.", {}),
            ("The wireless network shows connected on my laptop with no internet.", {}),
            ("Wi-Fi not working properly on my desktop after moving rooms.", {}),
            ("My computer connects to Wi-Fi but says no internet access.", {}),
            ("Laptop Wi-Fi keeps dropping whenever I join a video call.", {}),
            ("Cannot load pages even though my pc says Wi-Fi connected.", {}),
        ],
        "Ambiguous / Uncertain": [
            ("Something feels off.", {}),
            ("Things are acting weird today.", {}),
            ("Can you check this issue for me?", {}),
            ("Not sure what happened just now.", {}),
            ("System seems odd.", {}),
            ("Please look into this.", {}),
            ("Something unusual happened earlier.", {}),
            ("I noticed a strange problem.", {}),
        ],
    },
    "te": {
        "Phishing": [
            ("నా ఇమెయిల్‌కు నకిలీ ఇమెయిల్ వచ్చింది, అందులో లింక్ క్లిక్ చేసి పాస్‌వర్డ్ ఇవ్వమని అడిగారు.", {}),
            ("ఫిషింగ్ లింక్ ఉన్న అనుమానాస్పద ఇమెయిల్ వచ్చింది.", {}),
            ("గుర్తుతెలియని వ్యక్తి నుండి నకిలీ ఇమెయిల్ వచ్చి లింక్ క్లిక్ చేయమన్నారు.", {"expected_affected_asset": None}),
            ("బ్యాంక్ పేరుతో నకిలీ ఇమెయిల్ వచ్చి పాస్‌వర్డ్ అడుగుతున్నారు.", {}),
            ("నా మెయిల్‌లో ఫిషింగ్ సందేశం వచ్చింది, లింక్ క్లిక్ చేయవచ్చా?", {}),
            ("హెచ్ఆర్ పేరుతో నకిలీ ఇమెయిల్ వచ్చి లాగిన్ లింక్ క్లిక్ చేయమన్నారు.", {}),
            ("అనుమానాస్పద లింక్‌తో ఫిషింగ్ ఇమెయిల్ వచ్చింది.", {}),
            ("పాస్‌వర్డ్ మార్చమని నకిలీ ఇమెయిల్ వచ్చింది.", {}),
            ("నా ఇన్‌బాక్స్‌లో ఫిషింగ్ నకిలీ ఇమెయిల్ కనిపించింది.", {}),
        ],
        "Brute Force": [
            ("మా లాగిన్ పోర్టల్‌పై వరుసగా విఫలమైన లాగిన్ ప్రయత్నాలు జరుగుతున్నాయి.", {}),
            ("మా సిస్టమ్‌పై బ్రూట్ ఫోర్స్ దాడి మరియు విఫలమైన లాగిన్ ప్రయత్నాలు కనిపిస్తున్నాయి.", {"expected_affected_asset": None}),
            ("ఎవరో లాగిన్ పోర్టల్‌లో పాస్‌వర్డ్ గెస్సింగ్ బ్రూట్ ఫోర్స్ ప్రయత్నాలు చేస్తున్నారు.", {}),
            ("అధిక సంఖ్యలో విఫలమైన లాగిన్ ప్రయత్నాలు నమోదవుతున్నాయి.", {"expected_affected_asset": None}),
            ("వరుస లాగిన్ ప్రయత్నాలు మరియు బ్రూట్ ఫోర్స్ అలర్ట్ వచ్చింది.", {"expected_affected_asset": None}),
            ("మా ఉద్యోగుల ఖాతాలపై విఫలమైన లాగిన్ ప్రయత్నాలు కొనసాగుతున్నాయి.", {"expected_affected_asset": None}),
            ("లాగిన్ పేజీపై బ్రూట్ ఫోర్స్ పాస్‌వర్డ్ ప్రయత్నాలు జరుగుతున్నాయి.", {}),
            ("చాలా సార్లు విఫలమైన లాగిన్ ప్రయత్నాలు జరుగుతున్నాయి.", {"expected_affected_asset": None}),
            ("అనధికార బ్రూట్ ఫోర్స్ లాగిన్ ప్రయత్నాలు కనిపించాయి.", {"expected_affected_asset": None}),
        ],
        "Suspicious Login": [
            ("తెలియని ప్రదేశం నుండి నా ఇమెయిల్ ఖాతాలో అనుమానాస్పద లాగిన్ జరిగింది.", {}),
            ("వేరే దేశం నుండి తెలియని వ్యక్తి లాగిన్ అయినట్లు అలర్ట్ వచ్చింది.", {"expected_affected_asset": None}),
            ("నా ఖాతాలోకి అనుమానాస్పద లాగిన్ జరిగింది.", {"expected_affected_asset": None}),
            ("రాత్రి సమయంలో నా ఖాతాలో తెలియని వ్యక్తి లాగిన్ అయ్యాడు.", {"expected_affected_asset": None}),
            ("అనుమానాస్పద లాగిన్ నోటిఫికేషన్ నా ఫోన్‌కు వచ్చింది.", {"expected_affected_asset": None}),
            ("నేను ఉపయోగించని పరికరం నుండి అనుమానాస్పద లాగిన్ కనిపించింది.", {"expected_affected_asset": None}),
            ("నా పని ఇమెయిల్‌లో అనుమానాస్పద లాగిన్ జరిగింది.", {}),
            ("అకౌంట్‌లో తెలియని వ్యక్తి లాగిన్ అయినట్లు చూపిస్తోంది.", {"expected_affected_asset": None}),
            ("అనుమానాస్పద లాగిన్ మరియు పాస్‌వర్డ్ మార్పు ప్రయత్నం.", {}),
        ],
        "Account Takeover": [
            ("నా అనుమతి లేకుండా ఎవరో నా పాస్‌వర్డ్ మార్చారు.", {}),
            ("ఎవరో నా ఖాతా పాస్‌వర్డ్ మార్చివేశారు, నేను లాగిన్ కాలేకపోతున్నాను.", {"expected_priority": "High"}),
            ("నా అకౌంట్ హ్యాక్ చేసి పాస్‌వర్డ్ మార్చారు.", {}),
            ("నా అనుమతి లేకుండా ఖాతా పాస్‌వర్డ్ మార్చబడింది.", {}),
            ("ఎవరో నా ఖాతాను స్వాధీనం చేసుకుని పాస్‌వర్డ్ మార్చారు.", {}),
            ("నా ఇమెయిల్ పాస్‌వర్డ్ నాకు తెలియకుండా మారిపోయింది.", {"expected_affected_asset": "Email Account / Mail Service"}),
            ("అనుమతి లేకుండా పాస్‌వర్డ్ మార్చడం వల్ల ఖాతా లాక్ అయింది.", {"expected_priority": "High"}),
            ("నా ఖాతాలో ఎవరో పాస్‌వర్డ్ మార్చి నన్ను బయటకు పంపారు.", {"expected_priority": "High"}),
            ("పాస్‌వర్డ్ నా అనుమతి లేకుండా మార్చబడింది.", {}),
        ],
        "Ransomware": [
            ("నా ల్యాప్‌టాప్ ఫైల్స్ అన్నీ ర్యాన్సమ్‌వేర్ ద్వారా లాక్ అయ్యాయి.", {"expected_priority": "Critical"}),
            ("ర్యాన్సమ్‌వేర్ మెసేజ్ వచ్చి డబ్బు అడుగుతోంది.", {"expected_priority": "High"}),
            ("మా ఆఫీస్ కంప్యూటర్‌లో ర్యాన్సమ్‌వేర్ వల్ల ఫైల్స్ ఎన్‌క్రిప్ట్ అయ్యాయి.", {"expected_priority": "Critical"}),
            ("నా డెస్క్‌టాప్‌లో ర్యాన్సమ్‌వేర్ వైరస్ ఫైల్స్‌ను లాక్ చేసింది.", {"expected_priority": "Critical"}),
            ("ర్యాన్సమ్‌వేర్ అటాక్ వల్ల డాక్యుమెంట్లు ఓపెన్ కావడం లేదు.", {"expected_priority": "High"}),
            ("నా కంప్యూటర్ స్క్రీన్‌పై ర్యాన్సమ్‌వేర్ నోటీసు కనిపించింది.", {"expected_priority": "High"}),
            ("ఫైల్స్ లాక్ అయి ర్యాన్సమ్‌వేర్ డబ్బు డిమాండ్ చేస్తోంది.", {"expected_priority": "Critical"}),
            ("ల్యాప్‌టాప్‌లో ర్యాన్సమ్‌వేర్ ఇన్‌ఫెక్షన్ వచ్చింది.", {"expected_priority": "High"}),
        ],
        "Malware": [
            ("నా ల్యాప్‌టాప్‌లో మాల్వేర్ లేదా వైరస్ ఉన్నట్లు అనిపిస్తోంది.", {}),
            ("కంప్యూటర్‌లో వైరస్ వల్ల వింత పాప్‌అప్స్ వస్తున్నాయి.", {}),
            ("యాంటీవైరస్ స్కాన్‌లో మాల్వేర్ కనిపించింది.", {"expected_affected_asset": None}),
            ("నా డెస్క్‌టాప్ చాలా నెమ్మదిగా ఉంది, మాల్వేర్ ఉందేమో అని అనుమానం.", {}),
            ("ఒక ఫైల్ డౌన్‌లోడ్ చేసిన తర్వాత ల్యాప్‌టాప్‌లో వైరస్ అలర్ట్ వచ్చింది.", {}),
            ("నా కంప్యూటర్‌లో తెలియని ప్రోగ్రామ్స్ నడుస్తున్నాయి, బహుశా మాల్వేర్ కావచ్చు.", {}),
            ("వర్క్‌స్టేషన్‌లో ట్రోజన్ మాల్వేర్ గుర్తించబడింది.", {}),
            ("మాల్వేర్ కారణంగా నా ల్యాప్‌టాప్ సరిగ్గా పనిచేయడం లేదు.", {}),
        ],
        "DDoS": [
            ("మా కంపెనీ వెబ్‌సైట్‌పై అధిక ట్రాఫిక్ కారణంగా సర్వర్ డౌన్ అయింది (DDoS).", {}),
            ("డీడాస్ దాడి వల్ల వెబ్‌సైట్ పనిచేయడం లేదు.", {}),
            ("అధిక ట్రాఫిక్ ఫ్లడ్ కారణంగా సర్వర్ డౌన్ అయింది.", {}),
            ("డీడాస్ ట్రాఫిక్ వల్ల మా ఆన్‌లైన్ పోర్టల్ అందుబాటులో లేదు.", {}),
            ("వెబ్‌సైట్ పనిచేయడం లేదు మరియు సర్వర్ డౌన్ చూపిస్తోంది.", {}),
            ("మా సర్వర్‌పై భారీ డీడాస్ అటాక్ జరుగుతోంది.", {}),
            ("అధిక ట్రాఫిక్ కారణంగా వెబ్‌సైట్ చాలా నెమ్మదిగా ఉంది లేదా డౌన్ అయింది.", {}),
            ("డీడాస్ దాడి కారణంగా వినియోగదారులు వెబ్‌సైట్ ఓపెన్ చేయలేకపోతున్నారు.", {}),
        ],
        "Financial Fraud": [
            ("నేను చేయని బ్యాంక్ లావాదేవీలు నా ఖాతాలో కనిపిస్తున్నాయి.", {}),
            ("నా అనుమతి లేకుండా బ్యాంకు నుండి డబ్బు బదిలీ అయింది.", {}),
            ("నా బ్యాంక్ ఖాతాలో తెలియని లావాదేవీలు జరిగాయి.", {}),
            ("అనుమతి లేకుండా నా ఖాతా నుండి డబ్బు కట్ అయింది.", {}),
            ("నా బ్యాంక్ స్టేట్‌మెంట్‌లో నేను చేయని చెల్లింపులు ఉన్నాయి.", {}),
            ("తెలియని బ్యాంక్ ట్రాన్సాక్షన్లు వరుసగా జరుగుతున్నాయి.", {}),
            ("నా ఖాతా నుండి మోసపూరితంగా డబ్బు బదిలీ చేశారు.", {}),
            ("గుర్తుతెలియని ఆన్‌లైన్ బ్యాంక్ లావాదేవీలు కనిపించాయి.", {}),
        ],
        "Port Scanning": [
            ("మా సర్వర్‌పై పోర్ట్ స్కాన్ జరుగుతున్నట్లు ఫైర్‌వాల్ చూపిస్తోంది.", {}),
            ("తెలియని కంప్యూటర్ మా నెట్‌వర్క్‌లోని ఓపెన్ పోర్ట్స్‌ను స్కాన్ చేస్తోంది.", {}),
            ("అనేక పోర్ట్‌లపై వరుస కనెక్షన్ ప్రయత్నాలు మరియు పోర్ట్ స్కాన్ కనిపించింది.", {}),
            ("మా ఇంటర్నల్ సర్వర్‌పై పోర్ట్ స్కాన్ అలర్ట్ వచ్చింది.", {}),
            ("ఎవరో మా సిస్టమ్ ఓపెన్ పోర్ట్‌లను తనిఖీ చేస్తున్నారు (పోర్ట్ స్కాన్).", {}),
            ("నెట్‌వర్క్‌లో పోర్ట్ స్కాన్ యాక్టివిటీ గుర్తించబడింది.", {}),
            ("మా సర్వర్ పోర్ట్ 22 మరియు 80 పై పోర్ట్ స్కాన్ జరిగింది.", {}),
            ("అనధికార పోర్ట్ స్కాన్ లాగ్స్‌లో కనిపించింది.", {}),
        ],
        "General Technical Support": [
            ("తాజా అప్‌డేట్ తర్వాత నా ల్యాప్‌టాప్ చాలా నెమ్మదిగా నడుస్తోంది.", {}),
            ("నా కంప్యూటర్ స్క్రీన్ అప్పుడప్పుడు ఫ్లికర్ అవుతోంది.", {}),
            ("ప్రింటర్ నా ల్యాప్‌టాప్‌కు కనెక్ట్ కావడం లేదు.", {}),
            ("రీస్టార్ట్ చేసిన తర్వాత నా ల్యాప్‌టాప్‌లో ఆడియో రావడం లేదు.", {}),
            ("నా ల్యాప్‌టాప్ బ్యాటరీ చాలా త్వరగా తగ్గిపోతోంది.", {}),
            ("పీడీఎఫ్ ఓపెన్ చేసినప్పుడు అప్లికేషన్ క్రాష్ అవుతోంది.", {}),
            ("నా మానిటర్ కంప్యూటర్‌కు కనెక్ట్ కావడం లేదు.", {}),
            ("ల్యాప్‌టాప్ కీబోర్డ్‌లో కొన్ని కీలు పనిచేయడం లేదు.", {}),
        ],
        "Wi-Fi Troubleshooting": [
            ("నా ల్యాప్‌టాప్ వై-ఫైకి కనెక్ట్ అయింది కానీ ఇంటర్నెట్ రావడం లేదు.", {}),
            ("వై-ఫై కనెక్ట్ చూపిస్తోంది కానీ ఏ వెబ్‌సైట్ లోడ్ కావడం లేదు.", {}),
            ("నా ల్యాప్‌టాప్‌లో వై-ఫై ప్రతి ఐదు నిమిషాలకు డిస్‌కనెక్ట్ అవుతోంది.", {}),
            ("వై-ఫై సిగ్నల్ ఉంది కానీ ఇంటర్నెట్ కనెక్షన్ పనిచేయడం లేదు.", {}),
            ("రూటర్ రీస్టార్ట్ చేసినా నా కంప్యూటర్‌లో వై-ఫై ఇంటర్నెట్ రావడం లేదు.", {}),
            ("ఆఫీస్ వై-ఫైకి కనెక్ట్ అయింది కానీ పేజీలు ఓపెన్ కావడం లేదు.", {}),
            ("వీడియో కాల్ సమయంలో వై-ఫై తరచుగా కట్ అవుతోంది.", {}),
            ("నా ఫోన్ మరియు ల్యాప్‌టాప్‌లో వై-ఫై కనెక్ట్ అయి ఇంటర్నెట్ లేదు.", {}),
        ],
        "Ambiguous / Uncertain": [
            ("ఏదో తేడాగా అనిపిస్తోంది.", {}),
            ("ఈరోజు సిస్టమ్ వింతగా ఉంది.", {}),
            ("దయచేసి దీనిని చూడగలరా?", {}),
            ("ఇప్పుడే ఏదో జరిగింది కానీ అర్థం కాలేదు.", {}),
            ("కొంచెం విచిత్రమైన సమస్య వచ్చింది.", {}),
            ("దీని గురించి సహాయం కావాలి.", {}),
            ("సిస్టమ్ సరిగ్గా లేనట్లు ఉంది.", {}),
            ("ఏదో సమస్య కనిపిస్తోంది.", {}),
        ],
    },
    "hi": {
        "Phishing": [
            ("मुझे एक नकली ईमेल मिला है जिसमें पासवर्ड बदलने का लिंक है (फ़िशिंग)।", {}),
            ("मेरे इनबॉक्स में एक संदिग्ध लिंक के साथ फिशिंग ईमेल आया है।", {}),
            ("एचआर के नाम से नकली ईमेल आया है और लिंक पर क्लिक करने को कहा गया है।", {}),
            ("क्या यह ईमेल असली है? इसमें लॉगिन विवरण मांगने वाला संदिग्ध लिंक है।", {}),
            ("किसी ने स्पूफ्ड नकली ईमेल भेजकर मेरा पासवर्ड मांगा है।", {}),
            ("मुझे फ़िशिंग संदेश मिला जिसमें खाता सत्यापित करने का लिंक है।", {}),
            ("मेरे मेल पर नकली ईमेल आया है, कृपया जांचें।", {}),
            ("अज्ञात प्रेषक से फिशिंग ईमेल और संदिग्ध लिंक आया है।", {}),
            ("बैंक के नाम से नकली ईमेल आकर लिंक पर क्लिक करने को कह रहा है।", {}),
        ],
        "Brute Force": [
            ("लगातार असफल लॉगिन प्रयास और ब्रूट फोर्स हमला हो रहा है।", {}),
            ("हमारे लॉगिन पोर्टल पर बार-बार पासवर्ड अनुमान लगाने के प्रयास हो रहे हैं।", {}),
            ("असफल लॉगिन प्रयासों के कारण ब्रूट फोर्स अलर्ट आ रहा है।", {}),
            ("कर्मचारी खातों पर लगातार असफल लॉगिन और ब्रूट फोर्स कोशिशें चल रही हैं।", {}),
            ("हमारे पोर्टल पर हर सेकंड सैकड़ों असफल लॉगिन प्रयास हो रहे हैं।", {}),
            ("ऑटोमेटेड स्क्रिप्ट से ब्रूट फोर्स लॉगिन प्रयास किए जा रहे हैं।", {}),
            ("बार-बार गलत पासवर्ड डालकर लॉगिन प्रयास किया जा रहा है।", {}),
            ("लॉगिन पेज पर ब्रूट फोर्स पासवर्ड हमला दिख रहा है।", {}),
            ("असफल लॉगिन प्रयास रुक नहीं रहे हैं, शायद ब्रूट फोर्स है।", {}),
        ],
        "Suspicious Login": [
            ("किसी अज्ञात स्थान से मेरे ईमेल खाते में संदिग्ध लॉगिन हुआ है।", {}),
            ("दूसरे देश से मेरे खाते में अज्ञात लॉगिन का अलर्ट मिला।", {}),
            ("रात को मेरे खाते में किसी अनजान डिवाइस से संदिग्ध लॉगिन हुआ।", {}),
            ("मेरे काम के ईमेल में संदिग्ध लॉगिन दिखाई दे रहा है।", {}),
            ("अज्ञात लॉगिन की सूचना मेरे फोन पर आई है।", {}),
            ("किसी अनजान शहर से मेरे खाते में लॉगिन किया गया है।", {}),
            ("संदिग्ध लॉगिन अलर्ट मिला जबकि मैंने साइन इन नहीं किया।", {}),
            ("मेरे इनबॉक्स में अज्ञात लॉगिन गतिविधि दिख रही है।", {}),
            ("संदिग्ध लॉगिन और अनजान स्थान से एक्सेस का संदेश आया।", {}),
        ],
        "Account Takeover": [
            ("मेरी अनुमति के बिना किसी ने मेरा पासवर्ड बदल दिया है।", {}),
            ("किसी ने मेरा पासवर्ड बदल दिया और अब मेरा खाता लॉक हो गया है।", {"expected_priority": "High"}),
            ("मेरा खाता हैक हो गया है, पासवर्ड मेरी जानकारी के बिना बदल गया।", {}),
            ("बिना अनुमति के मेरे ईमेल का पासवर्ड बदल दिया गया।", {}),
            ("किसी ने मेरे खाते पर कब्जा कर लिया और पासवर्ड बदल दिया।", {}),
            ("मेरा पासवर्ड बदल दिया गया है और मैं लॉगिन नहीं कर पा रहा हूँ।", {"expected_priority": "High"}),
            ("अनधिकृत रूप से मेरा पासवर्ड बदला गया है।", {}),
            ("मेरे अकाउंट का पासवर्ड किसी और ने बदल दिया है।", {}),
            ("मेरी अनुमति के बिना पासवर्ड बदलाव की सूचना मिली है।", {}),
        ],
        "Ransomware": [
            ("मेरे लैपटॉप की सभी फाइलें रैनसमवेयर से लॉक हो गई हैं और पैसे मांगे जा रहे हैं।", {"expected_priority": "Critical"}),
            ("रैनसमवेयर हमले के कारण हमारे कंप्यूटर की फाइलें एन्क्रिप्ट हो गई हैं।", {"expected_priority": "Critical"}),
            ("स्क्रीन पर रैनसमवेयर का संदेश दिख रहा है और फिरौती मांगी जा रही है।", {"expected_priority": "High"}),
            ("डेस्कटॉप पर रैनसमवेयर वायरस ने सारे दस्तावेज लॉक कर दिए।", {"expected_priority": "Critical"}),
            ("रैनसमवेयर संक्रमण के बाद कोई भी फाइल नहीं खुल रही।", {"expected_priority": "High"}),
            ("कंप्यूटर पर रैनसमवेयर का फिरौती नोट मिला है।", {"expected_priority": "High"}),
            ("हमारे साझा फोल्डर में रैनसमवेयर से फाइलें लॉक हो गईं।", {"expected_priority": "Critical"}),
            ("लैपटॉप पर रैनसमवेयर अलर्ट आया है।", {"expected_priority": "High"}),
        ],
        "Malware": [
            ("मेरे लैपटॉप में मैलवेयर या वायरस होने का संदेह है।", {}),
            ("कंप्यूटर में वायरस के कारण अपने आप अजीब पॉप-अप खुल रहे हैं।", {}),
            ("एंटीवायरस स्कैन में मेरे वर्कस्टेशन पर मैलवेयर मिला है।", {}),
            ("एक फाइल डाउनलोड करने के बाद लैपटॉप में वायरस अलर्ट आया।", {}),
            ("डेस्कटॉप पर अज्ञात प्रोग्राम चल रहे हैं, शायद मैलवेयर है।", {}),
            ("मेरे कंप्यूटर पर ट्रोजन मैलवेयर का पता चला है।", {}),
            ("मैलवेयर संक्रमण की वजह से सिस्टम बहुत धीमा हो गया है।", {}),
            ("वर्कस्टेशन में वायरस या मैलवेयर की आशंका है।", {}),
        ],
        "DDoS": [
            ("अत्यधिक ट्रैफ़िक के कारण हमारी वेबसाइट बंद हो गई है और सर्वर डाउन है (डीडॉस)।", {}),
            ("डीडॉस हमले की वजह से हमारा सर्वर डाउन हो गया है।", {}),
            ("वेबसाइट पर भारी ट्रैफ़िक बाढ़ के कारण वेबसाइट बंद है।", {}),
            ("डीडॉस के कारण ग्राहक वेबसाइट खोल नहीं पा रहे हैं।", {}),
            ("हमारे सर्वर पर अत्यधिक ट्रैफ़िक आ रहा है और सेवा बंद है।", {}),
            ("वेब एप्लिकेशन पर डीडॉस हमला चल रहा है।", {}),
            ("अत्यधिक ट्रैफ़िक से सर्वर ओवरलोड होकर बंद हो गया है।", {}),
            ("डीडॉस ट्रैफ़िक की वजह से पोर्टल उपलब्ध नहीं है।", {}),
        ],
        "Financial Fraud": [
            ("मेरे बैंक खाते में ऐसे लेनदेन दिख रहे हैं जो मैंने नहीं किए।", {}),
            ("मेरी अनुमति के बिना मेरे खाते से पैसे ट्रांसफर हो गए।", {}),
            ("मेरे बैंक स्टेटमेंट में अज्ञात बैंक लेनदेन दिखाई दे रहे हैं।", {}),
            ("बिना मेरी जानकारी के बैंक खाते से पैसे निकाले गए हैं।", {}),
            ("अनजान वित्तीय लेनदेन लगातार मेरे खाते में हो रहे हैं।", {}),
            ("किसी ने धोखाधड़ी से मेरे बैंक खाते से पैसे भेज दिए।", {}),
            ("मेरे खाते में अनधिकृत बैंक लेनदेन की सूचना मिली है।", {}),
            ("मैं अपने बैंक खाते में अज्ञात ट्रांसफर देख रहा हूँ।", {}),
        ],
        "Port Scanning": [
            ("हमारे सर्वर पर पोर्ट स्कैन गतिविधि दिखाई दे रही है।", {}),
            ("कोई अनजान कंप्यूटर हमारे नेटवर्क के खुले पोर्ट्स की जांच कर रहा है।", {}),
            ("फ़ायरवॉल लॉग में लगातार पोर्ट स्कैन प्रयास दिख रहे हैं।", {}),
            ("आंतरिक सर्वर पर पोर्ट स्कैन अलर्ट ट्रिगर हुआ है।", {}),
            ("कई पोर्ट नंबरों पर अनधिकृत पोर्ट स्कैन हो रहा है।", {}),
            ("नेटवर्क मॉनिटर ने हमारे सर्वर पर पोर्ट स्कैन पकड़ा है।", {}),
            ("बाहरी आईपी से पोर्ट 22 और 80 पर पोर्ट स्कैन हो रहा है।", {}),
            ("हमारे कॉर्पोरेट नेटवर्क पर पोर्ट स्कैन चल रहा है।", {}),
        ],
        "General Technical Support": [
            ("नए अपडेट के बाद मेरा लैपटॉप बहुत धीमा चल रहा है।", {}),
            ("मेरे कंप्यूटर की स्क्रीन बार-बार झिलमिला रही है।", {}),
            ("प्रिंटर मेरे लैपटॉप से कनेक्ट नहीं हो रहा है।", {}),
            ("रीस्टार्ट के बाद मेरे कंप्यूटर में आवाज नहीं आ रही है।", {}),
            ("लैपटॉप की बैटरी बहुत जल्दी खत्म हो रही है।", {}),
            ("पीडीएफ खोलते समय एप्लिकेशन बार-बार बंद हो रहा है।", {}),
            ("मेरा एक्सटर्नल मॉनिटर लैपटॉप में नहीं दिख रहा है।", {}),
            ("लैपटॉप के कीबोर्ड के कुछ बटन काम नहीं कर रहे हैं।", {}),
        ],
        "Wi-Fi Troubleshooting": [
            ("मेरा लैपटॉप वाई-फाई से जुड़ा है, लेकिन इंटरनेट नहीं चल रहा है।", {}),
            ("वाई-फाई कनेक्ट दिख रहा है लेकिन कोई भी वेबसाइट नहीं खुल रही।", {}),
            ("मेरे लैपटॉप का वाई-फाई हर कुछ मिनट में डिस्कनेक्ट हो जाता है।", {}),
            ("सिग्नल पूरा है फिर भी वाई-फाई पर इंटरनेट काम नहीं कर रहा।", {}),
            ("राउटर रीस्टार्ट करने के बाद भी कंप्यूटर में वाई-फाई इंटरनेट नहीं है।", {}),
            ("ऑफिस के वाई-फाई से जुड़ने पर भी इंटरनेट एक्सेस नहीं मिल रहा।", {}),
            ("वीडियो कॉल के दौरान वाई-फाई बार-बार कट रहा है।", {}),
            ("लैपटॉप वाई-फाई से जुड़ा है पर कोई पेज लोड नहीं हो रहा।", {}),
        ],
        "Ambiguous / Uncertain": [
            ("कुछ ठीक नहीं लग रहा है।", {}),
            ("आज सिस्टम थोड़ा अजीब लग रहा है।", {}),
            ("कृपया इसे देख लें।", {}),
            ("अभी कुछ हुआ है लेकिन समझ नहीं आ रहा।", {}),
            ("कोई अजीब समस्या आ रही है।", {}),
            ("मुझे थोड़ी मदद चाहिए।", {}),
            ("सिस्टम में कुछ गड़बड़ लग रही है।", {}),
            ("कुछ असामान्य सा हुआ है।", {}),
        ],
    },
    "ta": {
        "Phishing": [
            ("கடவுச்சொல்லை மாற்றச் சொல்லும் போலி மின்னஞ்சல் (ஃபிஷிங்) வந்துள்ளது.", {}),
            ("சந்தேகத்திற்குரிய இணைப்புடன் ஒரு ஃபிஷிங் மின்னஞ்சல் எனக்கு வந்தது.", {}),
            ("எச்ஆர் பெயரில் போலி மின்னஞ்சல் வந்து இணைப்பை கிளிக் செய்யச் சொல்கிறது.", {}),
            ("இந்த மின்னஞ்சல் உண்மையானதா? உள்நுழைவு விவரங்களைக் கேட்கும் இணைப்பு உள்ளது.", {}),
            ("யாரோ போலி மின்னஞ்சல் அனுப்பி என் கடவுச்சொல்லைக் கேட்கிறார்கள்.", {}),
            ("கணக்கை உறுதிப்படுத்த இணைப்பை கிளிக் செய்யுமாறு ஃபிஷிங் செய்தி வந்தது.", {}),
            ("என் இன்பாக்ஸில் போலி மின்னஞ்சல் மற்றும் சந்தேகத்திற்குரிய இணைப்பு உள்ளது.", {}),
            ("வங்கி பெயரில் ஃபிஷிங் மின்னஞ்சல் வந்துள்ளது.", {}),
            ("தெரியாத நபரிடமிருந்து போலி மின்னஞ்சல் வந்தது.", {}),
        ],
        "Brute Force": [
            ("எங்கள் உள்நுழைவு பக்கத்தில் தொடர்ந்து தோல்வியுற்ற உள்நுழைவு முயற்சிகள் நடக்கின்றன.", {}),
            ("எங்கள் சிஸ்டத்தில் ப்ரூட் ஃபோர்ஸ் தாக்குதல் மற்றும் தோல்வியுற்ற உள்நுழைவு முயற்சிகள் உள்ளன.", {}),
            ("யாரோ கடவுச்சொல்லை யூகித்து ப்ரூட் ஃபோர்ஸ் உள்நுழைவு முயற்சிகள் செய்கிறார்கள்.", {}),
            ("பல முறை தோல்வியுற்ற உள்நுழைவு முயற்சிகள் பதிவாகியுள்ளன.", {}),
            ("ஊழியர் கணக்குகளில் தொடர் உள்நுழைவு முயற்சிகள் மற்றும் ப்ரூட் ஃபோர்ஸ் அலர்ட் உள்ளது.", {}),
            ("உள்நுழைவு போர்ட்டலில் ஒவ்வொரு நொடியும் தோல்வியுற்ற உள்நுழைவு முயற்சிகள் நடக்கின்றன.", {}),
            ("தானியங்கி முறையில் ப்ரூட் ஃபோர்ஸ் உள்நுழைவு முயற்சி நடக்கிறது.", {}),
            ("தவறான கடவுச்சொல்லை மீண்டும் மீண்டும் போட்டு உள்நுழைவு முயற்சி செய்கிறார்கள்.", {}),
            ("ப்ரூட் ஃபோர்ஸ் தாக்குதல் போல் தோல்வியுற்ற உள்நுழைவுகள் அதிகரித்துள்ளன.", {}),
        ],
        "Suspicious Login": [
            ("தெரியாத இடத்திலிருந்து என் மின்னஞ்சலில் சந்தேகத்திற்குரிய உள்நுழைவு நடந்துள்ளது.", {}),
            ("வேறொரு நாட்டிலிருந்து என் கணக்கில் அறியப்படாத உள்நுழைவு எச்சரிக்கை வந்தது.", {}),
            ("இரவில் என் கணக்கில் சந்தேகத்திற்குரிய உள்நுழைவு பதிவாகியுள்ளது.", {}),
            ("என் பணி மின்னஞ்சலில் அறியப்படாத உள்நுழைவு தெரிகிறது.", {}),
            ("நான் பயன்படுத்தாத சாதனத்திலிருந்து சந்தேகத்திற்குரிய உள்நுழைவு நடந்துள்ளது.", {}),
            ("அறியப்படாத உள்நுழைவு அறிவிப்பு என் தொலைபேசிக்கு வந்தது.", {}),
            ("தெரியாத நகரத்திலிருந்து என் கணக்கில் உள்நுழைந்துள்ளனர்.", {}),
            ("சந்தேகத்திற்குரிய உள்நுழைவு மற்றும் கணக்கு அணுகல் எச்சரிக்கை வந்தது.", {}),
            ("என் இன்பாக்ஸில் சந்தேகத்திற்குரிய உள்நுழைவு செயல்பாடு தெரிகிறது.", {}),
        ],
        "Account Takeover": [
            ("என் அனுமதியின்றி யாரோ என் கடவுச்சொல்லை மாற்றிவிட்டார்கள்.", {}),
            ("கடவுச்சொல் மாற்றப்பட்டதால் என் கணக்கு பூட்டப்பட்டது, என்னால் உள்நுழைய முடியவில்லை.", {"expected_priority": "High"}),
            ("என் கணக்கு ஹேக் செய்யப்பட்டு கடவுச்சொல் மாற்றப்பட்டுள்ளது.", {}),
            ("அனுமதி இல்லாமல் என் மின்னஞ்சல் கடவுச்சொல் மாற்றப்பட்டது.", {}),
            ("யாரோ என் கணக்கைக் கைப்பற்றி கடவுச்சொல்லை மாற்றியுள்ளனர்.", {}),
            ("எனக்குத் தெரியாமல் கடவுச்சொல் மாற்றப்பட்டு கணக்கு அணுக முடியவில்லை.", {"expected_priority": "High"}),
            ("அங்கீகரிக்கப்படாத முறையில் என் கடவுச்சொல் மாற்றப்பட்டுள்ளது.", {}),
            ("என் கணக்கின் கடவுச்சொல்லை வேறு யாரோ மாற்றிவிட்டார்கள்.", {}),
            ("என் அனுமதியின்றி கடவுச்சொல் மாற்றப்பட்டதாக எச்சரிக்கை வந்தது.", {}),
        ],
        "Ransomware": [
            ("என் லேப்டாப் கோப்புகள் அனைத்தும் ரான்சம்வேர் மூலம் பூட்டப்பட்டு பணம் கேட்கிறார்கள்.", {"expected_priority": "Critical"}),
            ("ரான்சம்வேர் தாக்குதலால் எங்கள் கணினியின் கோப்புகள் என்க்ரிப்ட் ஆகிவிட்டன.", {"expected_priority": "Critical"}),
            ("திரையில் ரான்சம்வேர் எச்சரிக்கை வந்து பணம் செலுத்தச் சொல்கிறது.", {"expected_priority": "High"}),
            ("டெஸ்க்டாப்பில் ரான்சம்வேர் வைரஸ் ஆவணங்களைப் பூட்டிவிட்டது.", {"expected_priority": "Critical"}),
            ("ரான்சம்வேர் பாதிப்பால் எந்தக் கோப்பையும் திறக்க முடியவில்லை.", {"expected_priority": "High"}),
            ("கணினியில் ரான்சம்வேர் குறிப்பு தோன்றியுள்ளது.", {"expected_priority": "High"}),
            ("பகிரப்பட்ட கோப்புறையில் ரான்சம்வேர் கோப்புகளைப் பூட்டியுள்ளது.", {"expected_priority": "Critical"}),
            ("லேப்டாப்பில் ரான்சம்வேர் அலர்ட் வந்துள்ளது.", {"expected_priority": "High"}),
        ],
        "Malware": [
            ("என் லேப்டாப்பில் மால்வேர் அல்லது வைரஸ் இருப்பதாக சந்தேகம் உள்ளது.", {}),
            ("கணினியில் வைரஸ் காரணமாக விசித்திரமான பாப்-அப்கள் வருகின்றன.", {}),
            ("ஆன்டிவைரஸ் சோதனையில் என் கணினியில் மால்வேர் கண்டறியப்பட்டது.", {}),
            ("ஒரு கோப்பை பதிவிறக்கம் செய்த பிறகு லேப்டாப்பில் வைரஸ் எச்சரிக்கை வந்தது.", {}),
            ("டெஸ்க்டாப்பில் தெரியாத நிரல்கள் தானாக இயங்குகின்றன, மால்வேர் இருக்கலாம்.", {}),
            ("என் கணினியில் ட்ரோஜன் மால்வேர் இருப்பது தெரிந்தது.", {}),
            ("மால்வேர் பாதிப்பால் என் கணினி மிகவும் மெதுவாக இயங்குகிறது.", {}),
            ("லேப்டாப்பில் வைரஸ் அல்லது மால்வேர் தொற்று ஏற்பட்டிருக்கலாம்.", {}),
        ],
        "DDoS": [
            ("அதிக போக்குவரத்து காரணமாக எங்கள் இணையதளம் செயல்படவில்லை மற்றும் சர்வர் முடங்கியது (டிடாஸ்).", {}),
            ("டிடாஸ் தாக்குதலால் எங்கள் சர்வர் முடங்கியது.", {}),
            ("இணையதளத்தில் அதிக போக்குவரத்து வெள்ளத்தால் இணையதளம் செயல்படவில்லை.", {}),
            ("டிடாஸ் காரணமாக பயனர்கள் இணையதளத்தைத் திறக்க முடியவில்லை.", {}),
            ("எங்கள் சர்வரில் அதிக போக்குவரத்து வந்து சேவை முடங்கியது.", {}),
            ("வலைத்தளத்தில் டிடாஸ் தாக்குதல் நடந்து கொண்டிருக்கிறது.", {}),
            ("அதிக போக்குவரத்தால் சர்வர் ஓவர்லோட் ஆகி முடங்கியது.", {}),
            ("டிடாஸ் போக்குவரத்தால் எங்கள் போர்ட்டல் கிடைக்கவில்லை.", {}),
        ],
        "Financial Fraud": [
            ("நான் செய்யாத வங்கிப் பரிவர்த்தனைகள் என் கணக்கில் தெரிகின்றன.", {}),
            ("என் அனுமதியின்றி என் வங்கிக் கணக்கிலிருந்து பணம் மாற்றப்பட்டுள்ளது.", {}),
            ("என் கணக்கு அறிக்கையில் தெரியாத வங்கிப் பரிவர்த்தனைகள் உள்ளன.", {}),
            ("எனக்குத் தெரியாமல் வங்கிக் கணக்கிலிருந்து பணம் எடுக்கப்பட்டுள்ளது.", {}),
            ("அடையாளம் தெரியாத பணப் பரிவர்த்தனைகள் என் கணக்கில் நடந்துள்ளன.", {}),
            ("யாரோ மோசடியாக என் வங்கிக் கணக்கிலிருந்து பணத்தை அனுப்பியுள்ளனர்.", {}),
            ("என் கணக்கில் அங்கீகரிக்கப்படாத வங்கிப் பரிவர்த்தனை எச்சரிக்கை வந்தது.", {}),
            ("தெரியாத ஆன்லைன் வங்கிப் பரிவர்த்தனைகள் தொடர்ந்து நடக்கின்றன.", {}),
        ],
        "Port Scanning": [
            ("எங்கள் சர்வரில் போர்ட் ஸ்கேன் செயல்பாடு தெரிகிறது.", {}),
            ("தெரியாத கணினி எங்கள் நெட்வொர்க்கில் திறந்த போர்ட்களை ஸ்கேன் செய்கிறது.", {}),
            ("ஃபயர்வால் பதிவுகளில் தொடர்ச்சியான போர்ட் ஸ்கேன் முயற்சிகள் உள்ளன.", {}),
            ("உள் சர்வரில் போர்ட் ஸ்கேன் அலர்ட் வந்துள்ளது.", {}),
            ("பல போர்ட் எண்களில் அங்கீகரிக்கப்படாத போர்ட் ஸ்கேன் நடக்கிறது.", {}),
            ("நெட்வொர்க் கண்காணிப்பில் போர்ட் ஸ்கேன் கண்டறியப்பட்டது.", {}),
            ("போர்ட் 22 மற்றும் 80 மீது போர்ட் ஸ்கேன் நடந்துள்ளது.", {}),
            ("எங்கள் கார்ப்பரேட் நெட்வொர்க்கில் போர்ட் ஸ்கேன் நடக்கிறது.", {}),
        ],
        "General Technical Support": [
            ("புதிய அப்டேட்டிற்குப் பிறகு என் லேப்டாப் மிகவும் மெதுவாக இயங்குகிறது.", {}),
            ("என் கணினித் திரை அடிக்கடி மினுமினுக்கிறது.", {}),
            ("பிரிண்டர் என் லேப்டாப்புடன் இணையவில்லை.", {}),
            ("மறுதொடக்கம் செய்த பிறகு என் கணினியில் ஒலி வரவில்லை.", {}),
            ("லேப்டாப் பேட்டரி மிக விரைவாக தீர்ந்துவிடுகிறது.", {}),
            ("பிடிஎஃப் திறக்கும்போது செயலி அடிக்கடி மூடுகிறது.", {}),
            ("என் வெளிப்புற மானிட்டரை லேப்டாப் கண்டறியவில்லை.", {}),
            ("லேப்டாப் விசைப்பலகையில் சில விசைகள் வேலை செய்யவில்லை.", {}),
        ],
        "Wi-Fi Troubleshooting": [
            ("என் லேப்டாப் வைஃபையில் இணைந்துள்ளது, ஆனால் இணையம் வேலை செய்யவில்லை.", {}),
            ("வைஃபை இணைந்ததாகக் காட்டுகிறது ஆனால் எந்த இணையதளமும் திறக்கவில்லை.", {}),
            ("என் லேப்டாப்பில் வைஃபை சில நிமிடங்களுக்கு ஒருமுறை துண்டிக்கப்படுகிறது.", {}),
            ("சிக்னல் இருந்தாலும் வைஃபையில் இணைய இணைப்பு இல்லை.", {}),
            ("ரவுட்டரை மறுதொடக்கம் செய்த பிறகும் கணினியில் வைஃபை இணையம் இல்லை.", {}),
            ("அலுவலக வைஃபையில் இணைந்தாலும் பக்கங்கள் திறக்கவில்லை.", {}),
            ("வீடியோ அழைப்பின்போது வைஃபை அடிக்கடி துண்டிக்கப்படுகிறது.", {}),
            ("லேப்டாப் வைஃபையில் இணைந்திருக்கிறது ஆனால் இணைய அணுகல் இல்லை.", {}),
        ],
        "Ambiguous / Uncertain": [
            ("ஏதோ சரியாகத் தெரியவில்லை.", {}),
            ("இன்று சிஸ்டம் விசித்திரமாக உள்ளது.", {}),
            ("தயவுசெய்து இதைப் பார்க்க முடியுமா?", {}),
            ("இப்போது ஏதோ நடந்தது ஆனால் புரியவில்லை.", {}),
            ("ஒரு விசித்திரமான பிரச்சனை தெரிகிறது.", {}),
            ("இதற்கு உதவி தேவை.", {}),
            ("கணினி சரியாக இல்லாதது போல் உள்ளது.", {}),
            ("ஏதோ ஒரு சிக்கல் தெரிகிறது.", {}),
        ],
    },
}


def build_benchmark_dataset(seed: int = SEED) -> dict[str, Any]:
    """Generate the 400-case multilingual benchmark dataset deterministically."""
    rng = random.Random(seed)
    records: list[dict[str, Any]] = []
    counter = 1

    for lang in ("en", "te", "hi", "ta"):
        lang_records: list[dict[str, Any]] = []
        for category in CATEGORIES:
            quota = CATEGORY_QUOTAS[category]
            samples = TEMPLATES[lang][category]
            if len(samples) < quota:
                raise ValueError(f"Insufficient templates for {lang}/{category}: {len(samples)} < {quota}")
            base_gt = CATEGORY_GROUND_TRUTH[category]
            for idx in range(quota):
                msg, overrides = samples[idx]
                gt = {**base_gt, **overrides}
                lang_records.append(
                    {
                        "id": f"MB-{lang.upper()}-{counter:03d}",
                        "original_message": msg,
                        "language": lang,
                        "expected_intent": gt["expected_intent"],
                        "expected_category": category,
                        "expected_priority": gt["expected_priority"],
                        "expected_affected_asset": gt["expected_affected_asset"],
                        "expected_incident_created": gt["expected_incident_created"],
                        "data_origin": "synthetic_benchmark_authored",
                        "labeling_protocol": "Independent ground-truth rubric applied prior to chatbot inference",
                    }
                )
                counter += 1
        rng.shuffle(lang_records)
        records.extend(lang_records)

    return {
        "metadata": {
            "benchmark_name": "Multilingual Cybersecurity Chatbot Phase 1 Benchmark",
            "seed": seed,
            "total_samples": len(records),
            "language_counts": {
                lang: sum(1 for r in records if r["language"] == lang)
                for lang in ("en", "te", "hi", "ta")
            },
            "category_counts": {
                cat: sum(1 for r in records if r["expected_category"] == cat)
                for cat in CATEGORIES
            },
            "data_origin_notice": (
                "All 400 samples are synthetic benchmark cases authored across English, Telugu, Hindi, and Tamil "
                "with independent pre-inference ground-truth labels. They are NOT real-world production user reports."
            ),
        },
        "samples": records,
    }


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    dataset = build_benchmark_dataset(seed=SEED)
    DATASET_PATH.write_text(json.dumps(dataset, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Generated {dataset['metadata']['total_samples']} samples -> {DATASET_PATH}")


if __name__ == "__main__":
    main()
