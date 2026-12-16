"""Universal Security Dataset and File Compatibility Engine (Phase 12)."""

from __future__ import annotations

import csv
import importlib.util
import io
import json
import math
from pathlib import Path
import re
from typing import Any
import xml.etree.ElementTree as ET
import zipfile

import numpy as np
import pandas as pd

from config import get_settings
from ml.predict import load_trained_bundle, predict_event
from services.suricata_service import MAX_NDJSON_LINE_BYTES, parse_suricata_upload_text
from services.wazuh_service import parse_wazuh_upload_text

SUPPORTED_EXTENSIONS = {".csv", ".json", ".ndjson", ".txt", ".log", ".xlsx", ".pcap", ".pcapng"}
MAX_JSON_NESTING_DEPTH = 32
MAX_INSPECTED_RECORDS = 5000
MAX_XLSX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024

PCAP_MAGIC_PREFIXES = (
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
)
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
ZIP_MAGIC = b"PK\x03\x04"

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class CompatibilityValidationError(ValueError):
    """Raised when an uploaded file fails security, size, or format validation."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def sanitize_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection characters in CSV exports."""
    if value is None:
        return ""
    text = str(value)
    if text and text[0] in CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def sanitize_upload_filename(raw_name: str | None) -> str:
    """Validate and sanitize an uploaded filename, blocking path traversal."""
    if not raw_name or not str(raw_name).strip():
        raise CompatibilityValidationError("Filename is required.", status_code=400)
    raw = str(raw_name).strip()
    if "\x00" in raw or "/" in raw or "\\" in raw or ".." in raw:
        raise CompatibilityValidationError("Invalid filename; path traversal characters are not permitted.", status_code=400)
    safe_name = Path(raw).name
    if not SAFE_FILENAME_RE.match(safe_name):
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", safe_name)
    if not safe_name or safe_name.startswith("."):
        raise CompatibilityValidationError("Invalid filename.", status_code=400)
    return safe_name


def _check_json_depth(obj: Any, max_depth: int = MAX_JSON_NESTING_DEPTH) -> None:
    """Iteratively validate JSON nesting depth to prevent stack/resource exhaustion."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise CompatibilityValidationError(
                f"JSON nesting depth exceeds maximum allowed ({max_depth}).",
                status_code=400,
            )
        if isinstance(current, dict):
            for val in current.values():
                if isinstance(val, (dict, list)):
                    stack.append((val, depth + 1))
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append((item, depth + 1))


def _is_binary_bytes(raw_bytes: bytes) -> bool:
    """Detect binary signatures or NUL bytes in files expected to be UTF-8 text."""
    sample = raw_bytes[:4096]
    if b"\x00" in sample:
        return True
    if any(sample.startswith(magic) for magic in (*PCAP_MAGIC_PREFIXES, PCAPNG_MAGIC, ZIP_MAGIC, b"\x7fELF", b"MZ")):
        return True
    return False


def _decode_utf8_text(raw_bytes: bytes) -> str:
    """Decode text bytes strictly as UTF-8 (supporting UTF-8 BOM)."""
    if _is_binary_bytes(raw_bytes):
        raise CompatibilityValidationError(
            "File content appears to be binary rather than valid UTF-8 text.",
            status_code=400,
        )
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CompatibilityValidationError(
            "File is not valid UTF-8 encoded text.",
            status_code=400,
        ) from exc


def _inspect_tabular_columns_and_rows(
    df: pd.DataFrame,
    raw_headers: list[str],
    model_features: list[str],
) -> dict[str, Any]:
    """Compare tabular headers and sampled rows against the frozen 77-feature schema."""
    trimmed_raw = [str(h).strip() for h in raw_headers]
    seen: set[str] = set()
    duplicate_columns: list[str] = []
    for h in trimmed_raw:
        if h in seen and h not in duplicate_columns:
            duplicate_columns.append(h)
        seen.add(h)

    model_set = set(model_features)
    df_clean = df.copy()
    df_clean.columns = [str(c).strip() for c in df_clean.columns]

    matched_columns = [col for col in model_features if col in df_clean.columns]
    missing_features = [col for col in model_features if col not in df_clean.columns]
    unsupported_columns = [
        col for col in trimmed_raw if col not in model_set and col.lower() not in {"label", "attack_cat", "timestamp", "source ip", "destination ip", "flow id"}
    ]

    invalid_fields: list[dict[str, Any]] = []
    valid_matched_features: list[str] = []
    sample_feature_rows: list[dict[str, float]] = []

    nan_or_inf_columns: list[str] = []
    for col in matched_columns:
        series = df_clean[col]
        # When duplicate headers existed, pandas might rename or yield a DataFrame
        if isinstance(series, pd.DataFrame):
            series = series.iloc[:, 0]
        numeric = pd.to_numeric(series, errors="coerce")
        non_null_orig = series.notna() & (series.astype(str).str.strip() != "")
        non_numeric_count = int((non_null_orig & numeric.isna()).sum())
        inf_count = int(np.isinf(numeric.fillna(0.0)).sum())
        nan_count = int(numeric.isna().sum())

        if non_numeric_count > 0:
            invalid_fields.append(
                {
                    "field": col,
                    "reason": f"{non_numeric_count} non-numeric or incompatible value(s)",
                }
            )
        if inf_count > 0 or nan_count > 0:
            nan_or_inf_columns.append(col)
        if int(np.isfinite(numeric).sum()) > 0 and non_numeric_count == 0:
            valid_matched_features.append(col)

    for _, row in df_clean.head(5).iterrows():
        feat_dict: dict[str, float] = {}
        for col in valid_matched_features:
            val = row[col]
            try:
                num = float(val)
                if math.isfinite(num):
                    feat_dict[col] = num
            except (TypeError, ValueError):
                continue
        sample_feature_rows.append(feat_dict)

    return {
        "matched_feature_count": len(valid_matched_features),
        "total_model_features": len(model_features),
        "feature_coverage_percentage": round((len(valid_matched_features) / len(model_features)) * 100.0, 2)
        if model_features
        else 0.0,
        "missing_features": missing_features,
        "duplicate_columns": duplicate_columns,
        "unsupported_columns": unsupported_columns[:50],
        "invalid_fields": invalid_fields,
        "nan_or_inf_columns": nan_or_inf_columns,
        "sample_feature_rows": sample_feature_rows,
    }


def _parse_xlsx_rows(raw_bytes: bytes) -> tuple[list[str], pd.DataFrame]:
    """Safely parse the first worksheet of an XLSX archive without executing macros."""
    if not raw_bytes.startswith(ZIP_MAGIC):
        raise CompatibilityValidationError("Invalid .xlsx file signature.", status_code=400)
    try:
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            names = set(zf.namelist())
            if "xl/workbook.xml" not in names:
                raise CompatibilityValidationError("Malformed .xlsx archive (missing xl/workbook.xml).", status_code=400)
            total_uncompressed = sum(info.file_size for info in zf.infolist())
            if total_uncompressed > MAX_XLSX_UNCOMPRESSED_BYTES:
                raise CompatibilityValidationError("XLSX uncompressed size exceeds safety limit.", status_code=413)

            shared_strings: list[str] = []
            if "xl/sharedStrings.xml" in names:
                ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                for si in ss_root.iter():
                    if si.tag.endswith("}si") or si.tag == "si":
                        text_parts = [t.text or "" for t in si.iter() if t.tag.endswith("}t") or t.tag == "t"]
                        shared_strings.append("".join(text_parts))

            sheet_candidates = sorted(n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml"))
            if not sheet_candidates:
                raise CompatibilityValidationError("Malformed .xlsx archive (no worksheet found).", status_code=400)
            sheet_root = ET.fromstring(zf.read(sheet_candidates[0]))

            rows: list[list[str]] = []
            for row_el in sheet_root.iter():
                if row_el.tag.endswith("}row") or row_el.tag == "row":
                    row_vals: list[str] = []
                    for cell in row_el:
                        if not (cell.tag.endswith("}c") or cell.tag == "c"):
                            continue
                        cell_type = cell.attrib.get("t", "")
                        val_el = next((ch for ch in cell if ch.tag.endswith("}v") or ch.tag == "v"), None)
                        inline_el = next((ch for ch in cell if ch.tag.endswith("}is") or ch.tag == "is"), None)
                        if cell_type == "s" and val_el is not None and val_el.text is not None:
                            idx = int(val_el.text)
                            row_vals.append(shared_strings[idx] if 0 <= idx < len(shared_strings) else "")
                        elif cell_type == "inlineStr" and inline_el is not None:
                            row_vals.append("".join(t.text or "" for t in inline_el.iter() if t.tag.endswith("}t") or t.tag == "t"))
                        elif val_el is not None and val_el.text is not None:
                            row_vals.append(val_el.text)
                        else:
                            row_vals.append("")
                    if any(v != "" for v in row_vals):
                        rows.append(row_vals)
                    if len(rows) > MAX_INSPECTED_RECORDS + 1:
                        break
    except zipfile.BadZipFile as exc:
        raise CompatibilityValidationError("Corrupted .xlsx ZIP container.", status_code=400) from exc
    except ET.ParseError as exc:
        raise CompatibilityValidationError("Malformed XML inside .xlsx worksheet.", status_code=400) from exc

    if not rows:
        raise CompatibilityValidationError("XLSX worksheet contains no rows.", status_code=400)
    headers = [str(h).strip() for h in rows[0]]
    data_rows = rows[1:]
    # Pad/trim rows to header length
    norm_rows = [r[: len(headers)] + [""] * max(0, len(headers) - len(r)) for r in data_rows]
    df = pd.DataFrame(norm_rows, columns=headers)
    return headers, df


def _analyze_structured_records(
    records: list[dict[str, Any]],
    model_features: list[str],
    raw_text: str | None = None,
) -> dict[str, Any]:
    """Detect Suricata, Wazuh, or CICIDS tabular JSON/NDJSON structure and feature coverage."""
    if not records:
        raise CompatibilityValidationError("No JSON records found in uploaded file.", status_code=400)

    first = records[0]
    if isinstance(first, dict) and ("event_type" in first or ("src_ip" in first and "dest_ip" in first and ("alert" in first or "flow" in first))):
        detected_structure = "suricata_eve"
        parsed = parse_suricata_upload_text(raw_text) if raw_text is not None else None
        valid_recs = parsed["events"] if parsed else []
        rejected_count = len(parsed.get("errors") or []) if parsed else 0
        sample_rows = [dict(r.get("raw_features") or {}) for r in valid_recs[:5]]
        present_keys: set[str] = set()
        for r in valid_recs:
            present_keys.update((r.get("raw_features") or {}).keys())
        matched = [c for c in model_features if c in present_keys]
        missing = [c for c in model_features if c not in present_keys]
        return {
            "detected_structure": detected_structure,
            "total_records": len(records),
            "valid_records": len(valid_recs),
            "rejected_records": rejected_count,
            "matched_feature_count": len(matched),
            "total_model_features": len(model_features),
            "feature_coverage_percentage": round((len(matched) / len(model_features)) * 100.0, 2) if model_features else 0.0,
            "missing_features": missing,
            "duplicate_columns": [],
            "invalid_fields": [{"field": "suricata_records", "reason": f"{rejected_count} rejected record(s)"}] if rejected_count else [],
            "sample_feature_rows": sample_rows,
        }

    if isinstance(first, dict) and ("rule" in first and ("agent" in first or "data" in first)):
        detected_structure = "wazuh_alert"
        parsed = parse_wazuh_upload_text(raw_text) if raw_text is not None else None
        valid_recs = parsed["events"] if parsed else []
        rejected_count = len(parsed.get("errors") or []) if parsed else 0
        sample_rows = [dict(r.get("raw_features") or {}) for r in valid_recs[:5]]
        present_keys = set()
        for r in valid_recs:
            present_keys.update((r.get("raw_features") or {}).keys())
        matched = [c for c in model_features if c in present_keys]
        missing = [c for c in model_features if c not in present_keys]
        return {
            "detected_structure": detected_structure,
            "total_records": len(records),
            "valid_records": len(valid_recs),
            "rejected_records": rejected_count,
            "matched_feature_count": len(matched),
            "total_model_features": len(model_features),
            "feature_coverage_percentage": round((len(matched) / len(model_features)) * 100.0, 2) if model_features else 0.0,
            "missing_features": missing,
            "duplicate_columns": [],
            "invalid_fields": [{"field": "wazuh_records", "reason": f"{rejected_count} rejected record(s)"}] if rejected_count else [],
            "sample_feature_rows": sample_rows,
        }

    # Generic JSON event / tabular records
    df = pd.DataFrame(records[:MAX_INSPECTED_RECORDS])
    tab = _inspect_tabular_columns_and_rows(df, list(df.columns), model_features)
    return {
        "detected_structure": "json_tabular_events",
        "total_records": len(records),
        "valid_records": len(records),
        "rejected_records": 0,
        **tab,
    }


def analyze_uploaded_dataset(
    *,
    filename: str | None,
    raw_bytes: bytes,
    run_sample_ml: bool = False,
) -> dict[str, Any]:
    """Inspect an uploaded dataset/log file and generate a compatibility report without DB mutation."""
    settings = get_settings()
    safe_name = sanitize_upload_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in SUPPORTED_EXTENSIONS:
        raise CompatibilityValidationError(
            f"Unsupported file extension '{ext or '(none)'}'. Supported: {', '.join(sorted(SUPPORTED_EXTENSIONS))}.",
            status_code=400,
        )

    if not raw_bytes:
        raise CompatibilityValidationError("Uploaded file is empty (0 bytes).", status_code=400)

    max_bytes = int(settings.max_upload_size_mb) * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise CompatibilityValidationError(
            f"Uploaded file exceeds maximum allowed size ({settings.max_upload_size_mb} MB).",
            status_code=413,
        )

    bundle = load_trained_bundle()
    model_features: list[str] = list(bundle["feature_columns"])
    total_model_features = len(model_features)

    # 1. PCAP / PCAPNG binary format inspection (never claim packet analysis without parser)
    if ext in {".pcap", ".pcapng"}:
        is_pcapng = raw_bytes.startswith(PCAPNG_MAGIC)
        is_pcap = any(raw_bytes.startswith(m) for m in PCAP_MAGIC_PREFIXES)
        if not (is_pcap or is_pcapng):
            raise CompatibilityValidationError(
                f"File '{safe_name}' does not have a valid PCAP/PCAPNG magic header.",
                status_code=400,
            )
        available_parsers = [pkg for pkg in ("scapy", "dpkt", "pyshark") if importlib.util.find_spec(pkg) is not None]
        return {
            "file_name": safe_name,
            "file_format": "pcapng" if is_pcapng else "pcap",
            "file_size_bytes": len(raw_bytes),
            "total_records": 0,
            "detected_structure": "pcapng_packet_capture" if is_pcapng else "pcap_packet_capture",
            "packet_parser_available": bool(available_parsers),
            "available_packet_parsers": available_parsers,
            "matched_feature_count": 0,
            "total_model_features": total_model_features,
            "feature_coverage_percentage": 0.0,
            "missing_features": model_features,
            "duplicate_columns": [],
            "invalid_fields": [],
            "compatibility_status": "Unsupported",
            "processing_limitations": [
                "No compatible packet parser (scapy, dpkt, or pyshark) is installed; PCAP/PCAPNG packet parsing is not performed.",
                "Raw packet captures cannot be passed directly to the 77-feature tabular XGBoost model.",
            ],
            "recommended_next_action": "Convert PCAP/PCAPNG flows into 77-feature CICFlowMeter CSV or Suricata EVE JSON before uploading.",
            "sample_ml_predictions": [],
        }

    # 2. Excel (.xlsx)
    if ext == ".xlsx":
        headers, df = _parse_xlsx_rows(raw_bytes)
        tab = _inspect_tabular_columns_and_rows(df, headers, model_features)
        matched = tab["matched_feature_count"]
        cov = tab["feature_coverage_percentage"]
        status_str = (
            "Compatible"
            if matched == total_model_features and not tab["invalid_fields"] and not tab["duplicate_columns"]
            else ("Partially compatible" if matched > 0 else "Incompatible")
        )
        limitations = _build_tabular_limitations(tab, total_model_features)
        return _finalize_report(
            file_name=safe_name,
            file_format="xlsx",
            file_size_bytes=len(raw_bytes),
            total_records=len(df),
            detected_structure="excel_tabular",
            analysis=tab,
            status_str=status_str,
            limitations=limitations,
            run_sample_ml=run_sample_ml,
        )

    # Text-based formats below require strict UTF-8 decoding
    text = _decode_utf8_text(raw_bytes)

    # 3. CSV (.csv)
    if ext == ".csv":
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if not lines:
            raise CompatibilityValidationError("CSV file contains no header or data rows.", status_code=400)
        try:
            raw_headers = next(csv.reader([lines[0]]))
        except csv.Error as exc:
            raise CompatibilityValidationError(f"Malformed CSV header: {exc}", status_code=400) from exc
        if len(raw_headers) < 2:
            raise CompatibilityValidationError(
                "Malformed CSV: expected at least 2 comma-separated columns.",
                status_code=400,
            )
        try:
            df = pd.read_csv(io.StringIO(text), nrows=MAX_INSPECTED_RECORDS, low_memory=False)
        except Exception as exc:
            raise CompatibilityValidationError(f"Malformed CSV content: {exc}", status_code=400) from exc
        if df.empty and len(lines) <= 1:
            raise CompatibilityValidationError("CSV file contains a header but zero data rows.", status_code=400)

        tab = _inspect_tabular_columns_and_rows(df, raw_headers, model_features)
        matched = tab["matched_feature_count"]
        status_str = (
            "Compatible"
            if matched == total_model_features and not tab["invalid_fields"] and not tab["duplicate_columns"]
            else ("Partially compatible" if matched > 0 else "Incompatible")
        )
        limitations = _build_tabular_limitations(tab, total_model_features)
        return _finalize_report(
            file_name=safe_name,
            file_format="csv",
            file_size_bytes=len(raw_bytes),
            total_records=len(df),
            detected_structure="cicids_tabular_csv" if matched >= 70 else "tabular_csv",
            analysis=tab,
            status_str=status_str,
            limitations=limitations,
            run_sample_ml=run_sample_ml,
        )

    # 4. JSON (.json)
    if ext == ".json":
        try:
            parsed_json = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CompatibilityValidationError(f"Malformed JSON file: {exc.msg}", status_code=400) from exc
        _check_json_depth(parsed_json)

        if isinstance(parsed_json, dict):
            if isinstance(parsed_json.get("records"), list):
                records = [r for r in parsed_json["records"] if isinstance(r, dict)]
            elif isinstance(parsed_json.get("hits", {}).get("hits"), list):
                records = [
                    h.get("_source", h)
                    for h in parsed_json["hits"]["hits"]
                    if isinstance(h, dict)
                ]
            else:
                records = [parsed_json]
        elif isinstance(parsed_json, list):
            records = [r for r in parsed_json if isinstance(r, dict)]
        else:
            raise CompatibilityValidationError("JSON root must be an object or array of event objects.", status_code=400)

        if not records:
            raise CompatibilityValidationError("JSON contains no valid event objects.", status_code=400)
        ndjson_equiv = "\n".join(json.dumps(r) for r in records[:MAX_INSPECTED_RECORDS])
        analysis = _analyze_structured_records(records[:MAX_INSPECTED_RECORDS], model_features, raw_text=ndjson_equiv)
        matched = analysis["matched_feature_count"]
        status_str = (
            "Compatible"
            if matched == total_model_features and not analysis["invalid_fields"]
            else ("Partially compatible" if matched > 0 else "Incompatible")
        )
        limitations = _build_structured_limitations(analysis, total_model_features)
        return _finalize_report(
            file_name=safe_name,
            file_format="json",
            file_size_bytes=len(raw_bytes),
            total_records=analysis["total_records"],
            detected_structure=analysis["detected_structure"],
            analysis=analysis,
            status_str=status_str,
            limitations=limitations,
            run_sample_ml=run_sample_ml,
        )

    # 5. NDJSON (.ndjson)
    if ext == ".ndjson":
        raw_lines = text.splitlines()
        non_empty = [ln for ln in raw_lines if ln.strip()]
        if not non_empty:
            raise CompatibilityValidationError("NDJSON file contains no records.", status_code=400)
        records: list[dict[str, Any]] = []
        malformed_lines: list[int] = []
        for idx, line in enumerate(raw_lines[:MAX_INSPECTED_RECORDS], start=1):
            stripped = line.strip()
            if not stripped:
                continue
            if len(stripped.encode("utf-8")) > MAX_NDJSON_LINE_BYTES:
                malformed_lines.append(idx)
                continue
            try:
                obj = json.loads(stripped)
                _check_json_depth(obj)
                if isinstance(obj, dict):
                    records.append(obj)
                else:
                    malformed_lines.append(idx)
            except (json.JSONDecodeError, CompatibilityValidationError):
                malformed_lines.append(idx)

        if not records:
            raise CompatibilityValidationError(
                f"Malformed NDJSON: 0 valid JSON objects parsed ({len(malformed_lines)} malformed line(s)).",
                status_code=400,
            )
        analysis = _analyze_structured_records(records, model_features, raw_text=text)
        if malformed_lines:
            analysis["invalid_fields"].append(
                {"field": "ndjson_lines", "reason": f"{len(malformed_lines)} malformed/oversized line(s): {malformed_lines[:10]}"}
            )
        matched = analysis["matched_feature_count"]
        status_str = (
            "Compatible"
            if matched == total_model_features and not analysis["invalid_fields"]
            else ("Partially compatible" if matched > 0 else "Incompatible")
        )
        limitations = _build_structured_limitations(analysis, total_model_features)
        return _finalize_report(
            file_name=safe_name,
            file_format="ndjson",
            file_size_bytes=len(raw_bytes),
            total_records=len(non_empty),
            detected_structure=analysis["detected_structure"],
            analysis=analysis,
            status_str=status_str,
            limitations=limitations,
            run_sample_ml=run_sample_ml,
        )

    # 6. Text logs (.txt, .log)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise CompatibilityValidationError("Log file contains no lines.", status_code=400)
    # Check if text log is actually JSON-lines
    json_records: list[dict[str, Any]] = []
    for ln in lines[:MAX_INSPECTED_RECORDS]:
        if ln.startswith("{"):
            try:
                obj = json.loads(ln)
                _check_json_depth(obj)
                if isinstance(obj, dict):
                    json_records.append(obj)
            except Exception:
                continue
    if json_records and len(json_records) >= max(1, len(lines[:10]) // 2):
        analysis = _analyze_structured_records(json_records, model_features, raw_text=text)
        matched = analysis["matched_feature_count"]
        status_str = "Partially compatible" if matched > 0 else "Incompatible"
        limitations = _build_structured_limitations(analysis, total_model_features)
        return _finalize_report(
            file_name=safe_name,
            file_format=ext.lstrip("."),
            file_size_bytes=len(raw_bytes),
            total_records=len(lines),
            detected_structure=f"text_wrapped_{analysis['detected_structure']}",
            analysis=analysis,
            status_str=status_str,
            limitations=limitations,
            run_sample_ml=run_sample_ml,
        )

    return {
        "file_name": safe_name,
        "file_format": ext.lstrip("."),
        "file_size_bytes": len(raw_bytes),
        "total_records": len(lines),
        "detected_structure": "unstructured_text_log",
        "matched_feature_count": 0,
        "total_model_features": total_model_features,
        "feature_coverage_percentage": 0.0,
        "missing_features": model_features,
        "duplicate_columns": [],
        "invalid_fields": [],
        "compatibility_status": "Incompatible",
        "processing_limitations": [
            "Unstructured text/syslog lines do not contain the 77 numeric CICIDS2017 flow features.",
            "Missing features are never fabricated from raw text logs.",
        ],
        "recommended_next_action": "Parse logs into Suricata/Wazuh JSON or extract 77 flow features before ML inference.",
        "sample_ml_predictions": [],
    }


def _build_tabular_limitations(tab: dict[str, Any], total_model_features: int) -> list[str]:
    lims: list[str] = []
    if tab["matched_feature_count"] < total_model_features:
        lims.append(
            f"Only {tab['matched_feature_count']}/{total_model_features} model features are available; "
            "missing features would be median-imputed and low-coverage predictions are not reliable."
        )
    if tab.get("duplicate_columns"):
        lims.append(f"Duplicate column names detected: {', '.join(tab['duplicate_columns'][:10])}.")
    if tab.get("invalid_fields"):
        lims.append("Non-numeric or incompatible data types detected in one or more matched feature columns.")
    if tab.get("nan_or_inf_columns"):
        lims.append(f"Missing/NaN/infinite values detected in {len(tab['nan_or_inf_columns'])} feature column(s).")
    lims.append("Schema compatibility alone does not establish real-world prediction accuracy or generalization.")
    return lims


def _build_structured_limitations(analysis: dict[str, Any], total_model_features: int) -> list[str]:
    lims = [
        f"Structured telemetry ({analysis['detected_structure']}) yields {analysis['matched_feature_count']}/{total_model_features} "
        f"({analysis['feature_coverage_percentage']}%) CICIDS2017 features; remaining features are unrecoverable without PCAP flow extraction.",
        "Median-imputed low-coverage ML predictions are not reliable and must not replace IDS rule/signature evidence.",
    ]
    if analysis.get("rejected_records"):
        lims.append(f"{analysis['rejected_records']} record(s) failed schema or timestamp validation.")
    return lims


def _finalize_report(
    *,
    file_name: str,
    file_format: str,
    file_size_bytes: int,
    total_records: int,
    detected_structure: str,
    analysis: dict[str, Any],
    status_str: str,
    limitations: list[str],
    run_sample_ml: bool,
) -> dict[str, Any]:
    matched = analysis["matched_feature_count"]
    total_feats = analysis["total_model_features"]

    if status_str == "Compatible":
        next_action = "Dataset matches the 77-feature schema and can be evaluated safely without modifying the frozen model."
    elif status_str == "Partially compatible":
        next_action = (
            "Use hybrid IDS routing / human review for telemetry alerts, or provide full 77-feature CICIDS2017 CSVs for reliable ML inference."
        )
    else:
        next_action = "Incompatible with the 77-feature ML model; inspect missing/invalid fields or convert telemetry before inference."

    sample_predictions: list[dict[str, Any]] = []
    if run_sample_ml and matched > 0 and analysis.get("sample_feature_rows"):
        for idx, feat_row in enumerate(analysis["sample_feature_rows"][:3], start=1):
            pred = predict_event(feat_row)
            sample_predictions.append(
                {
                    "sample_index": idx,
                    "predicted_label": pred["predicted_label"],
                    "is_malicious": pred["is_malicious"],
                    "confidence": pred["confidence"],
                    "populated_feature_count": pred["populated_feature_count"],
                    "total_feature_count": pred["total_feature_count"],
                    "feature_coverage_percentage": pred["feature_coverage_percentage"],
                    "low_feature_coverage": pred["low_feature_coverage"],
                    "feature_coverage_warning": pred["feature_coverage_warning"],
                    "reliability_note": (
                        "UNRELIABLE: Low feature coverage; median-imputed prediction."
                        if pred["low_feature_coverage"]
                        else "Full or sufficient feature coverage (schema-compatible; accuracy depends on domain match)."
                    ),
                }
            )

    return {
        "file_name": file_name,
        "file_format": file_format,
        "file_size_bytes": file_size_bytes,
        "total_records": total_records,
        "detected_structure": detected_structure,
        "matched_feature_count": matched,
        "total_model_features": total_feats,
        "feature_coverage_percentage": analysis["feature_coverage_percentage"],
        "missing_features": analysis["missing_features"],
        "duplicate_columns": analysis.get("duplicate_columns", []),
        "unsupported_columns": analysis.get("unsupported_columns", []),
        "invalid_fields": analysis.get("invalid_fields", []),
        "compatibility_status": status_str,
        "processing_limitations": limitations,
        "recommended_next_action": next_action,
        "sample_ml_predictions": sample_predictions,
    }


def export_compatibility_report_csv(report: dict[str, Any]) -> str:
    """Serialize a compatibility report to CSV with formula-injection neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Field", "Value"])
    scalar_keys = [
        "file_name",
        "file_format",
        "file_size_bytes",
        "total_records",
        "detected_structure",
        "matched_feature_count",
        "total_model_features",
        "feature_coverage_percentage",
        "compatibility_status",
        "recommended_next_action",
    ]
    for key in scalar_keys:
        writer.writerow([sanitize_csv_cell(key), sanitize_csv_cell(report.get(key))])
    writer.writerow(["duplicate_columns", sanitize_csv_cell("; ".join(report.get("duplicate_columns") or []))])
    writer.writerow(["missing_features", sanitize_csv_cell("; ".join(report.get("missing_features") or []))])
    writer.writerow(
        [
            "invalid_fields",
            sanitize_csv_cell(json.dumps(report.get("invalid_fields") or [])),
        ]
    )
    writer.writerow(
        [
            "processing_limitations",
            sanitize_csv_cell(" | ".join(report.get("processing_limitations") or [])),
        ]
    )
    return buf.getvalue()
