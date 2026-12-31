"""Tests and benchmark evaluation for the Multilingual Priority-Aware Cybersecurity Assistant."""

from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient
import pytest
from sklearn.metrics import precision_recall_fscore_support
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database.connection import Base, get_db  # noqa: E402
from database.models import ApprovalAuditLog, Incident  # noqa: E402
from main import app  # noqa: E402
from services.chatbot_extractor import extract_structured_incident  # noqa: E402
from services.multilingual_service import detect_language, normalize_to_english  # noqa: E402
from services.priority_service import assess_incident_priority  # noqa: E402


@pytest.fixture()
def client_and_db():
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    db = TestingSessionLocal()
    try:
        yield TestClient(app), db
    finally:
        db.close()
        app.dependency_overrides.clear()


def _register_and_login(client: TestClient, username: str, role: str) -> dict[str, str]:
    r = client.post(
        "/api/auth/register",
        json={"username": username, "email": f"{username}@example.edu", "password": "StrongPassword123", "role": role},
    )
    assert r.status_code == 201, r.text
    tok = client.post("/api/auth/login", json={"username_or_email": username, "password": "StrongPassword123"}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_multilingual_detection_and_normalization():
    cases = [
        ("Someone logged into my corporate email from an unknown location.", "en"),
        ("మా కంపెనీ వెబ్‌సైట్‌పై అధిక ట్రాఫిక్ కారణంగా సర్వర్ డౌన్ అయింది.", "te"),
        ("मुझे एक नकली ईमेल मिला है जिसमें पासवर्ड बदलने का लिंक है।", "hi"),
        ("எங்கள் உள்நுழைவு பக்கத்தில் தொடர்ந்து தோல்வியுற்ற உள்நுழைவு முயற்சிகள் நடக்கின்றன.", "ta"),
    ]
    for text, expected_lang in cases:
        code, conf, _ = detect_language(text)
        assert code == expected_lang
        assert conf >= 0.65
        norm, _, _ = normalize_to_english(text, code)
        assert len(norm) > 0


def test_ambiguous_translation_and_missing_details_never_invent_fields():
    # Unknown/unrecognized non-English text must set translation_uncertain=True and ask follow-ups
    code, _, name = detect_language("こんにちはテスト")
    norm, uncertain, _ = normalize_to_english("こんにちはテスト", code)
    assert uncertain is True

    ext = extract_structured_incident(
        original_message="Something feels weird today.",
        normalized_description="Something feels weird today.",
        source_language="en",
        source_language_name="English",
        translation_uncertain=False,
    )
    assert ext.source_ip is None
    assert ext.affected_asset is None
    assert ext.incident_type == "Uncertain"
    assert ext.evidence_availability == "insufficient"
    assert len(ext.follow_up_questions) >= 2

    prio = assess_incident_priority(ext)
    # Insufficient evidence must NOT become Critical or Low
    assert prio["priority"] == "Medium"
    assert prio["severity"] == "Unknown"


def test_priority_levels_critical_high_medium_low():
    # Critical: SQL Injection on production database ongoing
    ext_crit = extract_structured_incident(
        original_message="Ongoing SQL injection attack against our production database server bypassing login!",
        normalized_description="Ongoing SQL injection attack against our production database server bypassing login!",
        source_language="en", source_language_name="English", translation_uncertain=False,
    )
    assert assess_incident_priority(ext_crit)["priority"] == "Critical"

    # High: Phishing targeting login portal
    ext_high = extract_structured_incident(
        original_message="Received a phishing fake email with a malicious link targeting our login portal.",
        normalized_description="Received a phishing fake email with a malicious link targeting our login portal.",
        source_language="en", source_language_name="English", translation_uncertain=False,
    )
    assert assess_incident_priority(ext_high)["priority"] == "High"

    # Medium: Port scan with no outage
    ext_med = extract_structured_incident(
        original_message="Detected port scan probing ports from 8.8.8.8.",
        normalized_description="Detected port scan probing ports from 8.8.8.8.",
        source_language="en", source_language_name="English", translation_uncertain=False,
    )
    assert assess_incident_priority(ext_med)["priority"] in {"Medium", "Low"}

    # Low: Benign normal activity
    ext_low = extract_structured_incident(
        original_message="Employees are accessing the approved company website with valid login credentials and normal traffic.",
        normalized_description="Employees are accessing the approved company website with valid login credentials and normal traffic.",
        source_language="en", source_language_name="English", translation_uncertain=False,
    )
    assert assess_incident_priority(ext_low)["priority"] == "Low"


def test_chatbot_api_e2e_langgraph_rbac_escalation_and_audit(client_and_db):
    client, db = client_and_db
    # Unauthenticated blocked
    assert client.post("/api/chatbot/message", json={"message": "DDoS attack ongoing"}).status_code == 401

    analyst1_hdr = _register_and_login(client, "chat_analyst1", "analyst")
    analyst2_hdr = _register_and_login(client, "chat_analyst2", "analyst")
    admin_hdr = _register_and_login(client, "chat_admin", "admin")

    # Telugu DDoS report triggers 6-agent LangGraph workflow & creates Incident
    res = client.post(
        "/api/chatbot/message",
        json={"message": "మా కంపెనీ వెబ్‌సైట్‌పై అధిక ట్రాఫిక్ కారణంగా సర్వర్ డౌన్ అయింది (DDoS) from 8.8.8.8."},
        headers=analyst1_hdr,
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["language"]["code"] == "te"
    assert data["incident"]["incident_type"] == "DDoS"
    assert data["incident"]["source_ip"] == "8.8.8.8"
    assert data["priority"]["priority"] in {"High", "Critical"}
    assert data["workflow"]["executed"] is True
    assert data["workflow"]["simulation_mode"] is True
    inc_id = data["workflow"]["incident_id"]
    assert inc_id is not None
    sess_id = data["session_id"]

    # RBAC: analyst2 cannot view or escalate analyst1's session
    assert client.get(f"/api/chatbot/sessions/{sess_id}", headers=analyst2_hdr).status_code == 403
    assert client.post(f"/api/chatbot/sessions/{sess_id}/escalate", headers=analyst2_hdr).status_code == 403

    # analyst1 can escalate, and admin can approve (simulation only); analyst cannot approve
    esc = client.post(f"/api/chatbot/sessions/{sess_id}/escalate", json={"reason": "Server is down"}, headers=analyst1_hdr)
    assert esc.status_code == 200, esc.text
    assert client.post(f"/api/incidents/{inc_id}/approve", json={"reason": "test"}, headers=analyst1_hdr).status_code == 403

    app_resp = client.post(f"/api/incidents/{inc_id}/approve", json={"reason": "Approved simulation"}, headers=admin_hdr)
    assert app_resp.status_code == 200, app_resp.text
    assert app_resp.json()["is_actual_containment"] is False
    assert db.query(Incident).filter(Incident.id == inc_id).first() is not None
    assert db.query(ApprovalAuditLog).filter(ApprovalAuditLog.incident_id == inc_id).count() >= 3


def test_chatbot_evaluation_benchmark():
    """Evaluate language detection, extraction accuracy, priority macro-F1, and latency on 12 labeled cases."""
    benchmark = [
        ("Someone logged into my email from an unknown location.", "en", "Suspicious Login", "Medium"),
        ("I got a fake email phishing link asking for my password.", "en", "Phishing", "Medium"),
        ("My laptop might have ransomware malware infected.", "en", "Malware Suspicion", "Critical"),
        ("Ongoing SQL injection against our production database server!", "en", "SQL Injection", "Critical"),
        ("మా కంపెనీ వెబ్‌సైట్‌పై అధిక ట్రాఫిక్ కారణంగా సర్వర్ డౌన్ అయింది (DDoS).", "te", "DDoS", "Critical"),
        ("అనుమానాస్పద లాగిన్ మరియు పాస్‌వర్డ్ మార్పు ప్రయత్నం.", "te", "Suspicious Login", "Medium"),
        ("मुझे एक नकली ईमेल मिला है (फ़िशिंग)।", "hi", "Phishing", "Medium"),
        ("लगातार असफल लॉगिन प्रयास और ब्रूट फोर्स हमला।", "hi", "Brute Force", "Medium"),
        ("எங்கள் உள்நுழைவு பக்கத்தில் தோல்வியுற்ற உள்நுழைவு முயற்சிகள் நடக்கின்றன.", "ta", "Brute Force", "Medium"),
        ("சந்தேகத்திற்குரிய உள்நுழைவு மற்றும் கணக்கு அணுகல்.", "ta", "Suspicious Login", "Medium"),
        ("Something feels off.", "en", "Uncertain", "Medium"),
        ("Employees are accessing approved company websites with valid login and normal traffic.", "en", "Normal / Non-Threat", "Low"),
    ]
    t0 = time.perf_counter()
    lang_hits = 0
    type_hits = 0
    y_p_true, y_p_pred = [], []
    for text, exp_lang, exp_type, exp_prio in benchmark:
        code, _, name = detect_language(text)
        norm, unc, _ = normalize_to_english(text, code)
        ext = extract_structured_incident(
            original_message=text, normalized_description=norm,
            source_language=code, source_language_name=name, translation_uncertain=unc,
        )
        pr = assess_incident_priority(ext)
        if code == exp_lang:
            lang_hits += 1
        if ext.incident_type == exp_type:
            type_hits += 1
        y_p_true.append(exp_prio)
        y_p_pred.append(pr["priority"])

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    _, _, mf1, _ = precision_recall_fscore_support(y_p_true, y_p_pred, average="macro", zero_division=0)
    assert lang_hits / len(benchmark) >= 0.95
    assert type_hits / len(benchmark) >= 0.85
    assert mf1 >= 0.75
    assert elapsed_ms / len(benchmark) < 500.0


def test_support_intents_vs_security_incident_routing(client_and_db):
    """Ordinary password/PIN recovery must not trigger 6-agent investigation or admin escalation; compromise must."""
    client, db = client_and_db
    hdr = _register_and_login(client, "support_analyst", "analyst")

    # 1. Exact bug scenario: forgot laptop password (English)
    r_pwd = client.post(
        "/api/chatbot/message",
        json={"message": "I am unable to open my laptop because I forgot my password. What should I do?"},
        headers=hdr,
    )
    assert r_pwd.status_code == 200, r_pwd.text
    d_pwd = r_pwd.json()
    assert d_pwd["intent"] == "password_recovery"
    assert d_pwd["priority"]["priority"] == "Not Applicable"
    assert d_pwd["priority"]["severity"] == "Not Applicable"
    assert d_pwd["workflow"]["executed"] is False
    assert d_pwd["workflow"]["incident_id"] is None
    assert d_pwd["recommendations"]["admin_assistance_required"] is False
    assert any("Windows" in q or "operating system" in q.lower() for q in d_pwd["follow_up_questions"])
    assert db.query(Incident).count() == 0

    # 2. Forgotten PIN (English)
    r_pin = client.post(
        "/api/chatbot/message",
        json={"message": "I forgot my PIN to unlock my Windows laptop."},
        headers=hdr,
    )
    assert r_pin.status_code == 200, r_pin.text
    assert r_pin.json()["intent"] == "pin_recovery"
    assert r_pin.json()["workflow"]["executed"] is False
    assert db.query(Incident).count() == 0

    # 3. Multilingual password recovery (Telugu, Hindi, Tamil) -> no security incident created
    for msg, exp_lang in [
        ("నేను నా పాస్‌వర్డ్ మర్చిపోయాను, ల్యాప్‌టాప్ తెరవలేకపోతున్నాను.", "te"),
        ("मैं अपना पासवर्ड भूल गया हूँ और लैपटॉप नहीं खुल रहा है।", "hi"),
        ("நான் என் கடவுச்சொல் மறந்துவிட்டேன், லேப்டாப் திறக்க முடியவில்லை.", "ta"),
    ]:
        rm = client.post("/api/chatbot/message", json={"message": msg}, headers=hdr)
        assert rm.status_code == 200, rm.text
        dm = rm.json()
        assert dm["language"]["code"] == exp_lang
        assert dm["intent"] == "password_recovery"
        assert dm["workflow"]["executed"] is False

    assert db.query(Incident).count() == 0

    # 4. Unauthorized password change / account takeover -> MUST trigger 6-agent security incident
    r_takeover = client.post(
        "/api/chatbot/message",
        json={"message": "Someone changed my password without permission from an unknown location!"},
        headers=hdr,
    )
    assert r_takeover.status_code == 200, r_takeover.text
    d_take = r_takeover.json()
    assert d_take["intent"] == "security_incident_report"
    assert d_take["priority"]["priority"] in {"Medium", "High", "Critical"}
    assert d_take["workflow"]["executed"] is True
    assert d_take["workflow"]["incident_id"] is not None
    assert db.query(Incident).count() == 1


def test_ten_scenarios_storage_dedup_and_redaction(client_and_db):
    """Test all 10 required scenarios, separate conversation storage, credential redaction, and no duplicate incidents."""
    from database.models import ChatbotMessage, ChatbotSession

    client, db = client_and_db
    hdr = _register_and_login(client, "ten_analyst", "analyst")

    # 1-5 & 10: Non-incident support / informational / ambiguous -> 0 Incidents created
    support_cases = [
        ("I forgot my laptop password. What should I do?", "password_recovery"),
        ("I forgot my Windows PIN.", "pin_recovery"),
        ("My laptop is connected to Wi-Fi, but I cannot access the internet.", "wifi_troubleshooting"),
        ("How do I complete Gmail password recovery?", "password_recovery"),
        ("What is strong password advice?", "general_cybersecurity_question"),
        ("Something is wrong with my computer.", "uncertain"),
    ]
    for msg, exp_intent in support_cases:
        resp = client.post("/api/chatbot/message", json={"message": msg}, headers=hdr)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["intent"] == exp_intent
        assert body["workflow"]["executed"] is False
        assert body["workflow"]["incident_id"] is None

    assert db.query(Incident).count() == 0
    assert db.query(ChatbotSession).count() == 6
    assert db.query(ChatbotMessage).count() == 12

    # 6-9: Genuine security incidents -> Incident created, 6-agent workflow executed
    sec_cases = [
        "Suspicious login to my corporate email from an unknown location.",
        "Someone changed my password without permission!",
        "I clicked a phishing link and submitted my credentials on a fake email page.",
        "My laptop may have ransomware malware encrypting files!",
    ]
    for msg in sec_cases:
        resp = client.post("/api/chatbot/message", json={"message": msg}, headers=hdr)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["intent"] == "security_incident_report"
        assert body["workflow"]["executed"] is True
        assert body["workflow"]["incident_id"] is not None

    assert db.query(Incident).count() == 4

    # Duplicate incident prevention in same session + credential redaction
    dup_s = client.post(
        "/api/chatbot/message",
        json={"message": "DDoS traffic flood on our server password=MySecret123!"},
        headers=hdr,
    ).json()
    first_inc_id = dup_s["workflow"]["incident_id"]
    assert db.query(Incident).count() == 5

    # Follow-up in same session with same attack category must NOT create duplicate Incident
    dup_s2 = client.post(
        "/api/chatbot/message",
        json={"message": "The DDoS flood is still ongoing!", "session_id": dup_s["session_id"]},
        headers=hdr,
    ).json()
    assert dup_s2["workflow"]["incident_id"] == first_inc_id
    assert db.query(Incident).count() == 5

    # Credential redaction verified in stored ChatbotMessage
    stored_msgs = db.query(ChatbotMessage).filter(ChatbotMessage.session_id == dup_s["session_id"]).all()
    assert all("MySecret123!" not in m.original_text for m in stored_msgs)


def test_unauthorized_password_change_vs_brute_force_and_followups(client_and_db):
    """Unauthorized password change -> Suspicious Login / Possible Account Takeover (not Brute Force), with evidence-based priority and access/login follow-ups."""
    client, _ = client_and_db
    hdr = _register_and_login(client, "takeover_analyst", "analyst")

    # 1. Unauthorized password change without attacker IP or lockout
    r_pw = client.post(
        "/api/chatbot/message",
        json={"message": "Someone changed my password without permission."},
        headers=hdr,
    )
    assert r_pw.status_code == 200, r_pw.text
    d_pw = r_pw.json()
    assert d_pw["intent"] == "security_incident_report"
    assert d_pw["incident"]["incident_type"] == "Suspicious Login / Possible Account Takeover"
    assert d_pw["incident"]["suspected_attack_category"] != "Brute Force"
    assert d_pw["incident"]["source_ip"] is None
    assert d_pw["priority"]["priority"] == "Medium"
    assert any("access the account" in q.lower() for q in d_pw["follow_up_questions"])
    assert any("unfamiliar login activity" in q.lower() for q in d_pw["follow_up_questions"])

    # 2. Same scenario WITH lockout evidence -> priority reassessed to High
    r_lock = client.post(
        "/api/chatbot/message",
        json={"message": "Someone changed my password without permission and I am locked out and cannot access my account."},
        headers=hdr,
    )
    assert r_lock.status_code == 200, r_lock.text
    d_lock = r_lock.json()
    assert d_lock["incident"]["incident_type"] == "Suspicious Login / Possible Account Takeover"
    assert d_lock["priority"]["priority"] == "High"

    # 3. Repeated password-guessing attempts -> Brute Force
    r_bf = client.post(
        "/api/chatbot/message",
        json={"message": "Repeated failed login attempts and password guessing against our login portal."},
        headers=hdr,
    )
    assert r_bf.status_code == 200, r_bf.text
    d_bf = r_bf.json()
    assert d_bf["incident"]["incident_type"] == "Brute Force"
    assert d_bf["incident"]["suspected_attack_category"] == "Brute Force"


def test_unauthorized_financial_transactions(client_and_db):
    """Unauthorized financial transactions -> Financial Account Compromise / Unauthorized Transaction, Banking / Financial Account, High priority default, ongoing+access follow-ups."""
    client, _ = client_and_db
    hdr = _register_and_login(client, "finance_analyst", "analyst")

    for msg in [
        "I noticed transactions I did not make.",
        "There are unknown bank transactions on my profile.",
        "Someone had money transferred without my permission.",
    ]:
        r = client.post("/api/chatbot/message", json={"message": msg}, headers=hdr)
        assert r.status_code == 200, r.text
        data = r.json()
        assert data["intent"] == "security_incident_report"
        assert data["incident"]["incident_type"] == "Financial Account Compromise / Unauthorized Transaction"
        assert data["incident"]["affected_asset"] == "Banking / Financial Account"
        assert data["incident"]["source_ip"] is None
        assert data["priority"]["priority"] == "High"
        assert any("ongoing" in q.lower() for q in data["follow_up_questions"])
        assert any("bank account" in q.lower() and "accessible" in q.lower() for q in data["follow_up_questions"])

    # Ongoing + lockout impact reassesses priority to Critical
    r_crit = client.post(
        "/api/chatbot/message",
        json={"message": "Unknown bank transactions are ongoing right now and I am locked out of my account."},
        headers=hdr,
    )
    assert r_crit.status_code == 200, r_crit.text
    assert r_crit.json()["priority"]["priority"] == "Critical"


def test_human_friendly_jargon_free_recommendations(client_and_db):
    """Verify recommendations for all 7 core threat scenarios are plain-language, actionable, jargon-free, and never invent evidence."""
    client, _ = client_and_db
    hdr = _register_and_login(client, "plain_lang_analyst", "analyst")

    scenarios = [
        ("I got a fake email phishing link asking for my password.", ["sender", "links", "it team"]),
        ("My computer files are locked by ransomware demanding money.", ["disconnect", "ransom", "it"]),
        ("Repeated failed login attempts and password guessing on our login page.", ["two-step verification", "password", "it"]),
        ("Someone logged into my account from an unknown location.", ["password", "sign out", "two-step verification"]),
        ("Our company website is down because of a DDoS flood of traffic.", ["network", "traffic", "slowdown"]),
        ("My laptop seems infected with malware and a virus.", ["disconnect", "passwords", "it"]),
        ("I noticed unknown bank transactions I did not make.", ["bank", "freeze", "password"]),
    ]

    jargon_terms = [
        "safe sandbox",
        "spf, dkim, dmarc",
        "oauth/api tokens",
        "syn cookies",
        "edr",
        "c2",
        "exfiltrate",
        "lateral movement",
    ]

    for msg, expected_words in scenarios:
        res = client.post("/api/chatbot/message", json={"message": msg}, headers=hdr)
        assert res.status_code == 200, res.text
        data = res.json()
        recs = data["recommendations"]
        assert len(recs["immediate_actions"]) >= 2
        assert len(recs["investigation_steps"]) >= 1
        assert len(recs["preventive_measures"]) >= 1
        assert recs["why_necessary"]
        combined_text = " ".join(
            recs["immediate_actions"]
            + [recs["why_necessary"]]
            + recs["investigation_steps"]
            + recs["preventive_measures"]
        ).lower()
        for word in expected_words:
            assert word in combined_text, f"Expected '{word}' in plain-language guidance for: {msg}"
        for jargon in jargon_terms:
            assert jargon not in combined_text, f"Unexpected jargon '{jargon}' in guidance for: {msg}"
        # Never invent an IP address when none was provided
        assert data["incident"]["source_ip"] is None
