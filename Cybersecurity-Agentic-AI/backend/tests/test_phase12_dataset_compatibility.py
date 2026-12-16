"""Phase 12: Universal Security Dataset and File Compatibility Engine Tests."""

from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import sys
from pathlib import Path
import zipfile

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import get_settings  # noqa: E402
from database.connection import Base, get_db  # noqa: E402
from database.models import Incident, NetworkEvent, User  # noqa: E402
from main import app  # noqa: E402
from ml.predict import get_active_model_path, load_trained_bundle  # noqa: E402
from services.auth_service import create_access_token, hash_password  # noqa: E402

EXPECTED_FROZEN_MODEL_SHA256 = "80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE"


@pytest.fixture()
def isolated_db():
    """Provide an isolated in-memory SQLite database session."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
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
        yield db
    finally:
        db.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)


def _auth_header(client: TestClient, username: str, role: str) -> dict[str, str]:
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "email": f"{username}@example.edu", "password": "StrongPassword123", "role": role},
    )
    assert reg.status_code == 201, reg.text
    resp = client.post("/api/auth/login", json={"username_or_email": username, "password": "StrongPassword123"})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _viewer_header(db, username: str) -> dict[str, str]:
    viewer = User(
        username=username,
        email=f"{username}@example.edu",
        hashed_password=hash_password("StrongPassword123"),
        role="viewer",
        is_active=True,
    )
    db.add(viewer)
    db.commit()
    db.refresh(viewer)
    return {"Authorization": f"Bearer {create_access_token(str(viewer.id), extra_claims={'role': 'viewer'})}"}


def _build_minimal_xlsx(headers: list[str], rows: list[list[str]]) -> bytes:
    """Create a valid minimal .xlsx ZIP archive in memory without external dependencies."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            "</Types>",
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/></sheets>'
            "</workbook>",
        )
        all_rows = [headers, *rows]
        row_xml = []
        for r_idx, r in enumerate(all_rows, start=1):
            cells = "".join(f'<c t="inlineStr"><is><t>{val}</t></is></c>' for val in r)
            row_xml.append(f'<row r="{r_idx}">{cells}</row>')
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f"<sheetData>{''.join(row_xml)}</sheetData>"
            "</worksheet>",
        )
    return buf.getvalue()


def test_phase12_csv_compatibility_matrix(isolated_db):
    """Scenarios 1, 2, 3, 4, 5, 14, 17, 18: Valid, reordered, missing, invalid types, malformed, duplicate columns, DB & model preservation."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "p12_csv_analyst", "analyst")

    bundle = load_trained_bundle()
    cols = list(bundle["feature_columns"])
    medians = [float(v) for v in bundle["imputer"].statistics_]

    # 1. Valid CICIDS-style CSV (77/77)
    csv_valid = ",".join(cols) + "\n" + ",".join(str(v) for v in medians) + "\n"
    r1 = client.post(
        "/api/ml/datasets/analyze?run_sample_ml=true",
        headers=headers,
        files={"file": ("cicids_valid.csv", csv_valid.encode("utf-8"), "text/csv")},
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1["compatibility_status"] == "Compatible"
    assert d1["matched_feature_count"] == 77
    assert d1["total_model_features"] == 77
    assert d1["feature_coverage_percentage"] == 100.0
    assert d1["missing_features"] == []
    assert len(d1["sample_ml_predictions"]) == 1
    assert d1["sample_ml_predictions"][0]["low_feature_coverage"] is False

    # 2. CSV with reordered columns
    rev_cols = list(reversed(cols))
    rev_vals = list(reversed(medians))
    csv_reordered = ",".join(rev_cols) + "\n" + ",".join(str(v) for v in rev_vals) + "\n"
    r2 = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("cicids_reordered.csv", csv_reordered.encode("utf-8"), "text/csv")},
    )
    assert r2.status_code == 200
    assert r2.json()["compatibility_status"] == "Compatible"
    assert r2.json()["matched_feature_count"] == 77

    # 3 & 15. CSV with missing features + low-feature-coverage prediction warning
    csv_partial = "Destination Port,Flow Duration\n22,12000\n"
    r3 = client.post(
        "/api/ml/datasets/analyze?run_sample_ml=true",
        headers=headers,
        files={"file": ("partial.csv", csv_partial.encode("utf-8"), "text/csv")},
    )
    assert r3.status_code == 200
    d3 = r3.json()
    assert d3["compatibility_status"] == "Partially compatible"
    assert d3["matched_feature_count"] == 2
    assert len(d3["missing_features"]) == 75
    assert d3["sample_ml_predictions"][0]["low_feature_coverage"] is True
    assert "UNRELIABLE" in d3["sample_ml_predictions"][0]["reliability_note"]

    # 4. CSV with invalid data types
    csv_bad_types = "Destination Port,Flow Duration\nnot_a_port,12000\n"
    r4 = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("bad_types.csv", csv_bad_types.encode("utf-8"), "text/csv")},
    )
    assert r4.status_code == 200
    d4 = r4.json()
    assert any(item["field"] == "Destination Port" for item in d4["invalid_fields"])
    assert d4["matched_feature_count"] == 1

    # 5. Malformed CSV
    r5 = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("malformed.csv", b"single_column_without_commas\nonly_one_col\n", "text/csv")},
    )
    assert r5.status_code == 400

    # 14. Duplicate columns
    dup_headers = cols + ["Destination Port"]
    dup_vals = medians + [80.0]
    csv_dup = ",".join(dup_headers) + "\n" + ",".join(str(v) for v in dup_vals) + "\n"
    r14 = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("dup_cols.csv", csv_dup.encode("utf-8"), "text/csv")},
    )
    assert r14.status_code == 200
    assert "Destination Port" in r14.json()["duplicate_columns"]
    assert r14.json()["compatibility_status"] == "Partially compatible"

    # 17. Existing DB records preserved (0 rows inserted during compatibility checks)
    assert db.query(NetworkEvent).count() == 0
    assert db.query(Incident).count() == 0

    # 18. Frozen model SHA-256 unchanged
    model_sha = hashlib.sha256(get_active_model_path().read_bytes()).hexdigest().upper()
    assert model_sha == EXPECTED_FROZEN_MODEL_SHA256


def test_phase12_json_ndjson_suricata_wazuh_xlsx_pcap_and_text_logs(isolated_db):
    """Scenarios 6, 7, 8, 9, 10, 15 + XLSX, PCAP, TXT/LOG, and CSV formula export protection."""
    client = TestClient(app)
    headers = _auth_header(client, "p12_multi_analyst", "analyst")
    ts = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()

    # 6. Valid generic JSON security events
    r_json = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("events.json", json.dumps([{"Destination Port": 443, "Flow Duration": 5000}]).encode("utf-8"), "application/json")},
    )
    assert r_json.status_code == 200
    assert r_json.json()["compatibility_status"] == "Partially compatible"
    assert r_json.json()["matched_feature_count"] == 2

    # 7 & 9. Suricata-style JSON & NDJSON
    suri_rec = {
        "timestamp": ts,
        "event_type": "alert",
        "src_ip": "93.184.216.34",
        "dest_ip": "10.0.0.15",
        "src_port": 54321,
        "dest_port": 22,
        "proto": "TCP",
        "alert": {"signature_id": 2001219, "signature": "ET SCAN Potential SSH Scan", "severity": 2},
        "flow": {"age": 12, "pkts_toserver": 10, "pkts_toclient": 8, "bytes_toserver": 1000, "bytes_toclient": 800},
    }
    r_suri = client.post(
        "/api/ml/datasets/analyze?run_sample_ml=true",
        headers=headers,
        files={"file": ("suricata_eve.json", json.dumps([suri_rec]).encode("utf-8"), "application/json")},
    )
    assert r_suri.status_code == 200, r_suri.text
    assert r_suri.json()["detected_structure"] == "suricata_eve"
    assert r_suri.json()["matched_feature_count"] == 6
    assert r_suri.json()["compatibility_status"] == "Partially compatible"
    assert r_suri.json()["sample_ml_predictions"][0]["low_feature_coverage"] is True

    # 7 & 10. Wazuh-style NDJSON
    wz_rec = {
        "id": "1710000100.1",
        "timestamp": ts,
        "rule": {"id": "5710", "description": "SSH alert", "level": 10},
        "agent": {"id": "007", "name": "web-01"},
        "data": {"srcip": "93.184.216.34", "dstip": "10.0.0.15", "dstport": "22", "protocol": "tcp"},
    }
    ndjson_payload = json.dumps(wz_rec) + "\n" + "{broken_line\n"
    r_wz = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("wazuh_alerts.ndjson", ndjson_payload.encode("utf-8"), "application/x-ndjson")},
    )
    assert r_wz.status_code == 200, r_wz.text
    assert r_wz.json()["detected_structure"] == "wazuh_alert"
    assert r_wz.json()["matched_feature_count"] == 1
    assert any(item["field"] == "ndjson_lines" for item in r_wz.json()["invalid_fields"])

    # 8. Completely malformed NDJSON -> 400
    r_bad_nd = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("bad.ndjson", b"{not json\n[1,2,3]\n", "application/x-ndjson")},
    )
    assert r_bad_nd.status_code == 400

    # Excel (.xlsx)
    xlsx_bytes = _build_minimal_xlsx(["Destination Port", "Flow Duration"], [["22", "15000"]])
    r_xlsx = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("sample.xlsx", xlsx_bytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")},
    )
    assert r_xlsx.status_code == 200, r_xlsx.text
    assert r_xlsx.json()["file_format"] == "xlsx"
    assert r_xlsx.json()["matched_feature_count"] == 2
    assert r_xlsx.json()["compatibility_status"] == "Partially compatible"

    # PCAP (.pcap) -> Unsupported without claiming packet parsing
    pcap_bytes = b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00"
    r_pcap = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("capture.pcap", pcap_bytes, "application/octet-stream")},
    )
    assert r_pcap.status_code == 200, r_pcap.text
    assert r_pcap.json()["compatibility_status"] == "Unsupported"
    assert r_pcap.json()["packet_parser_available"] is False

    # Text log (.log) -> Incompatible unstructured log
    r_log = client.post(
        "/api/ml/datasets/analyze",
        headers=headers,
        files={"file": ("auth.log", b"Dec 9 10:00:00 host sshd[123]: Failed password for root\n", "text/plain")},
    )
    assert r_log.status_code == 200
    assert r_log.json()["compatibility_status"] == "Incompatible"
    assert r_log.json()["matched_feature_count"] == 0

    # CSV formula injection protection on report download
    malicious_report = {**r_log.json(), "recommended_next_action": "=CMD('calc')", "missing_features": ["+1+1"]}
    r_export = client.post("/api/ml/datasets/compatibility-report/csv", headers=headers, json=malicious_report)
    assert r_export.status_code == 200
    assert "'=CMD('calc')" in r_export.text
    assert "'+1+1" in r_export.text


def test_phase12_security_controls_extensions_size_empty_and_auth(isolated_db, monkeypatch):
    """Scenarios 11, 12, 13, 16: Unsupported extension, oversized, empty file, path traversal, and RBAC."""
    db = isolated_db
    client = TestClient(app)
    analyst_headers = _auth_header(client, "p12_sec_analyst", "analyst")
    viewer_headers = _viewer_header(db, "p12_sec_viewer")

    # 16. Unauthenticated & viewer rejected
    assert client.post(
        "/api/ml/datasets/analyze",
        files={"file": ("a.csv", b"a,b\n1,2\n", "text/csv")},
    ).status_code == 401
    assert client.post(
        "/api/ml/datasets/analyze",
        headers=viewer_headers,
        files={"file": ("a.csv", b"a,b\n1,2\n", "text/csv")},
    ).status_code == 403

    # 11. Unsupported file extension
    assert client.post(
        "/api/ml/datasets/analyze",
        headers=analyst_headers,
        files={"file": ("payload.exe", b"MZ\x90\x00", "application/octet-stream")},
    ).status_code == 400

    # Binary disguised as .csv
    assert client.post(
        "/api/ml/datasets/analyze",
        headers=analyst_headers,
        files={"file": ("fake.csv", b"MZ\x90\x00\x00", "text/csv")},
    ).status_code == 400

    # 13. Empty file
    assert client.post(
        "/api/ml/datasets/analyze",
        headers=analyst_headers,
        files={"file": ("empty.csv", b"", "text/csv")},
    ).status_code == 400

    # Path traversal in filename
    assert client.post(
        "/api/ml/datasets/analyze",
        headers=analyst_headers,
        files={"file": ("../../etc/passwd.csv", b"a,b\n1,2\n", "text/csv")},
    ).status_code == 400

    # 12. Oversized upload (temporarily set max_upload_size_mb=1)
    settings = get_settings()
    monkeypatch.setattr(settings, "max_upload_size_mb", 1)
    oversized = b"a,b\n" + (b"1,2\n" * 300000)
    r_big = client.post(
        "/api/ml/datasets/analyze",
        headers=analyst_headers,
        files={"file": ("big.csv", oversized, "text/csv")},
    )
    assert r_big.status_code == 413
