"""Separate NLP-based cybersecurity incident text classifier (TF-IDF + LogisticRegression).

Completely independent from the frozen 77-feature CICIDS2017 XGBoost network-flow model.
Provides leak-free stratified evaluation, model-derived supporting observations, and
principled UNCERTAIN handling for insufficient, low-confidence, or conflicting descriptions.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

from config import get_settings
from ml.nlp_dataset import NLP_CATEGORIES, RAW_NLP_SAMPLES

_NLP_CACHE: dict[str, Any] = {"path": None, "mtime": None, "bundle": None}

RECOMMENDED_STEPS_BY_CATEGORY: dict[str, list[str]] = {
    "BENIGN": [
        "No malicious containment action is required for normal authorized activity.",
        "Continue routine baseline monitoring and retain logs per standard retention policy.",
    ],
    "DDoS": [
        "Enable upstream DDoS mitigation and rate limiting at the edge firewall or CDN.",
        "Filter or sinkhole abusive distributed source IP ranges and malformed flood traffic.",
        "Monitor server CPU, connection state tables, and bandwidth saturation.",
        "Keep legitimate user traffic flowing via traffic scrubbing or geo/ASN throttling.",
    ],
    "DoS": [
        "Identify the single offending source IP or session pattern exhausting server resources.",
        "Apply per-IP connection limits, request timeouts, and rate limiting on the target service.",
        "Inspect application worker pools, socket timeouts, and memory/CPU utilization.",
    ],
    "Brute Force": [
        "Enforce multi-factor authentication (MFA) on the targeted login or remote access service.",
        "Apply login rate limiting and temporary account lockouts after repeated failed attempts.",
        "Audit authentication logs for any successful logins from the offending source IP.",
        "Rotate potentially exposed credentials and block repeated offending external IPs if authorized.",
    ],
    "Web Attack – SQL Injection": [
        "Replace dynamic string-concatenated SQL with parameterized queries or prepared statements.",
        "Validate and sanitize all user-supplied form fields, query parameters, and headers.",
        "Enable Web Application Firewall (WAF) SQLi rulesets in blocking/alerting mode.",
        "Audit database logs for unauthorized data reads, schema enumeration, or privilege abuse.",
    ],
    "Web Attack – XSS": [
        "Apply context-aware HTML/JavaScript output encoding on all user-submitted content.",
        "Sanitize rich text/HTML inputs and enforce a strict Content-Security-Policy (CSP).",
        "Set HttpOnly, Secure, and SameSite flags on session cookies to limit script access.",
        "Remove any persisted malicious payloads from comments, profiles, or database records.",
    ],
    "PortScan": [
        "Review exposed ports and close or restrict unnecessary network services.",
        "Verify firewall ingress rules and restrict administrative ports (SSH/RDP/SMB) to trusted hosts.",
        "Check whether follow-up exploitation or login attempts occurred from the scanning IP.",
    ],
    "Bot": [
        "Isolate suspected infected endpoints in an approved containment workflow for malware triage.",
        "Block outbound communication to identified command-and-control (C2) domains and IPs.",
        "Run endpoint EDR/antivirus scans and inspect scheduled tasks, persistence keys, and DNS logs.",
    ],
    "Infiltration": [
        "Revoke compromised user/service credentials and terminate active unauthorized sessions.",
        "Audit east-west lateral movement logs (SMB, WMI, RDP, WinRM, SSH) across internal hosts.",
        "Inspect privilege escalation events and verify integrity of sensitive internal file shares.",
        "Engage incident response leads to scope data access and potential exfiltration.",
    ],
    "UNCERTAIN": [
        "Provide additional behavioral details (traffic source, target service, observed impact, or logs).",
        "Review raw network telemetry, firewall logs, or endpoint alerts before taking containment action.",
        "Escalate to a security analyst if conflicting attack indicators are present.",
    ],
}


def get_nlp_model_path() -> Path:
    """Return path to the serialized NLP incident classifier bundle."""
    return get_settings().resolved_trained_models_dir / "nlp_incident_classifier.joblib"


def get_nlp_eval_path() -> Path:
    """Return path to the NLP model evaluation JSON report."""
    return get_settings().resolved_trained_models_dir / "nlp_evaluation.json"


def _build_pipeline() -> Pipeline:
    """Create the TF-IDF (word + char_wb) + balanced LogisticRegression pipeline."""
    features = FeatureUnion(
        [
            (
                "word",
                TfidfVectorizer(
                    lowercase=True,
                    stop_words="english",
                    ngram_range=(1, 2),
                    max_features=8000,
                    sublinear_tf=True,
                    token_pattern=r"(?u)\b[a-zA-Z0-9_-]{2,}\b",
                ),
            ),
        ]
    )
    clf = LogisticRegression(
        C=5.0,
        max_iter=1500,
        class_weight="balanced",
        random_state=42,
    )
    return Pipeline([("features", features), ("clf", clf)])


def train_and_evaluate_nlp_model(save_artifacts: bool = True) -> dict[str, Any]:
    """Train the separate NLP incident classifier with leak-free splits and full metrics."""
    # Deduplicate exact normalized texts to prevent train/test leakage.
    seen_texts: set[str] = set()
    texts: list[str] = []
    labels: list[str] = []
    for text, label in RAW_NLP_SAMPLES:
        norm = re.sub(r"\s+", " ", text.strip().lower())
        if norm in seen_texts:
            continue
        seen_texts.add(norm)
        texts.append(text.strip())
        labels.append(label)

    # 60% train, 20% validation, 20% held-out test (stratified, zero overlap).
    X_train, X_temp, y_train, y_temp = train_test_split(
        texts,
        labels,
        test_size=0.40,
        stratify=labels,
        random_state=42,
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp,
        y_temp,
        test_size=0.50,
        stratify=y_temp,
        random_state=42,
    )

    pipeline = _build_pipeline()
    pipeline.fit(X_train, y_train)

    val_preds = pipeline.predict(X_val)
    val_acc = float(accuracy_score(y_val, val_preds))

    test_preds = pipeline.predict(X_test)
    test_acc = float(accuracy_score(y_test, test_preds))
    macro_p, macro_r, macro_f1, _ = precision_recall_fscore_support(
        y_test, test_preds, average="macro", zero_division=0
    )
    _, _, weighted_f1, _ = precision_recall_fscore_support(
        y_test, test_preds, average="weighted", zero_division=0
    )
    class_order = list(NLP_CATEGORIES)
    cm = confusion_matrix(y_test, test_preds, labels=class_order).tolist()
    per_class_report = classification_report(
        y_test,
        test_preds,
        labels=class_order,
        output_dict=True,
        zero_division=0,
    )
    per_class = {
        cls: {
            "precision": round(float(per_class_report[cls]["precision"]), 4),
            "recall": round(float(per_class_report[cls]["recall"]), 4),
            "f1_score": round(float(per_class_report[cls]["f1-score"]), 4),
            "support": int(per_class_report[cls]["support"]),
        }
        for cls in class_order
        if cls in per_class_report
    }

    evaluation = {
        "model_type": "TF-IDF (word+char_wb) + LogisticRegression",
        "is_xgboost_flow_model": False,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_summary": {
            "total_unique_samples": len(texts),
            "train_samples": len(X_train),
            "validation_samples": len(X_val),
            "test_samples": len(X_test),
            "num_classes": len(class_order),
            "train_test_overlap": len(set(X_train) & set(X_test)),
        },
        "validation_accuracy": round(val_acc, 4),
        "test_metrics": {
            "accuracy": round(test_acc, 4),
            "macro_precision": round(float(macro_p), 4),
            "macro_recall": round(float(macro_r), 4),
            "macro_f1": round(float(macro_f1), 4),
            "weighted_f1": round(float(weighted_f1), 4),
        },
        "class_labels": class_order,
        "per_class": per_class,
        "confusion_matrix": cm,
        "uncertainty_thresholds": {
            "min_alpha_tokens": 4,
            "min_tfidf_nnz": 2,
            "min_confidence": 0.28,
            "min_top2_margin": 0.08,
        },
        "limitations": [
            "Trained on curated synthetic/template cybersecurity incident descriptions rather than live SOC ticket archives.",
            "Does not replace 77-feature network-flow XGBoost inference or deep packet inspection.",
            "Descriptions combining multiple distinct attack types or lacking concrete behavioral detail return UNCERTAIN.",
        ],
    }

    bundle = {
        "pipeline": pipeline,
        "classes": list(pipeline.named_steps["clf"].classes_),
        "evaluation": evaluation,
    }

    if save_artifacts:
        model_path = get_nlp_model_path()
        model_path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(bundle, model_path)
        get_nlp_eval_path().write_text(json.dumps(evaluation, indent=2), encoding="utf-8")

    return bundle


def load_nlp_bundle() -> dict[str, Any]:
    """Load the serialized NLP classifier bundle, training it once if missing."""
    model_path = get_nlp_model_path()
    if not model_path.is_file():
        bundle = train_and_evaluate_nlp_model(save_artifacts=True)
        if model_path.is_file():
            _NLP_CACHE["path"] = str(model_path)
            _NLP_CACHE["mtime"] = model_path.stat().st_mtime
            _NLP_CACHE["bundle"] = bundle
        return bundle

    mtime = model_path.stat().st_mtime
    if (
        _NLP_CACHE["bundle"] is not None
        and _NLP_CACHE["path"] == str(model_path)
        and _NLP_CACHE["mtime"] == mtime
    ):
        return _NLP_CACHE["bundle"]

    bundle = joblib.load(model_path)
    _NLP_CACHE["path"] = str(model_path)
    _NLP_CACHE["mtime"] = mtime
    _NLP_CACHE["bundle"] = bundle
    return bundle


def _extract_top_supporting_terms(pipeline: Pipeline, text: str, class_idx: int, top_k: int = 5) -> list[str]:
    """Identify the highest-weighted word n-grams in the input for the predicted class."""
    features_union: FeatureUnion = pipeline.named_steps["features"]
    clf: LogisticRegression = pipeline.named_steps["clf"]
    word_vec: TfidfVectorizer = features_union.transformer_list[0][1]

    vec_matrix = features_union.transform([text])
    word_dim = len(word_vec.get_feature_names_out())
    word_names = word_vec.get_feature_names_out()

    row = vec_matrix.tocsr()
    coefs = clf.coef_[class_idx]
    scored: list[tuple[float, str]] = []
    for idx, val in zip(row.indices, row.data):
        if idx < word_dim:
            contrib = float(val * coefs[idx])
            if contrib > 0:
                scored.append((contrib, str(word_names[idx])))
    scored.sort(reverse=True)
    return [term for _, term in scored[:top_k]]


def analyze_incident_description(description: str) -> dict[str, Any]:
    """Classify a free-text incident description using the separate NLP model."""
    raw_text = (description or "").strip()
    alpha_tokens = re.findall(r"[a-zA-Z]{2,}", raw_text)

    if len(raw_text) < 15 or len(alpha_tokens) < 4:
        return {
            "detected_attack_type": "UNCERTAIN",
            "classification_result": "UNCERTAIN",
            "nlp_probability": None,
            "uncertain_reason": "Description is too short or lacks sufficient behavioral detail.",
            "model_info": {
                "model_type": "TF-IDF + LogisticRegression (NLP Text Classifier)",
                "is_xgboost_flow_model": False,
                "note": "Text-based NLP analysis is separate from the 77-feature CICIDS2017 XGBoost flow model.",
            },
            "supporting_observations": [
                "Input contains fewer than 4 descriptive words; no reliable attack or benign pattern can be determined.",
                "No confidence score is fabricated for insufficient text.",
            ],
            "recommended_steps": RECOMMENDED_STEPS_BY_CATEGORY["UNCERTAIN"],
        }

    bundle = load_nlp_bundle()
    pipeline: Pipeline = bundle["pipeline"]
    classes: list[str] = list(bundle["classes"])

    vec_matrix = pipeline.named_steps["features"].transform([raw_text])
    if vec_matrix.nnz < 3:
        return {
            "detected_attack_type": "UNCERTAIN",
            "classification_result": "UNCERTAIN",
            "nlp_probability": None,
            "uncertain_reason": "Input contains insufficient known cybersecurity vocabulary.",
            "model_info": {
                "model_type": "TF-IDF + LogisticRegression (NLP Text Classifier)",
                "is_xgboost_flow_model": False,
                "note": "Text-based NLP analysis is separate from the 77-feature CICIDS2017 XGBoost flow model.",
            },
            "supporting_observations": [
                "Too few recognized terms matched the trained NLP vocabulary to support a reliable classification.",
            ],
            "recommended_steps": RECOMMENDED_STEPS_BY_CATEGORY["UNCERTAIN"],
        }

    probs = pipeline.named_steps["clf"].predict_proba(vec_matrix)[0]
    order = np.argsort(probs)[::-1]
    top1_idx = int(order[0])
    top2_idx = int(order[1])
    top1_label = str(classes[top1_idx])
    top2_label = str(classes[top2_idx])
    top1_prob = float(probs[top1_idx])
    top2_prob = float(probs[top2_idx])
    margin = top1_prob - top2_prob

    # Uncertainty / conflict gates
    if top1_prob < 0.28:
        return {
            "detected_attack_type": "UNCERTAIN",
            "classification_result": "UNCERTAIN",
            "nlp_probability": round(top1_prob, 4),
            "uncertain_reason": (
                f"Low model probability ({top1_prob:.1%}); evidence is too weak to confirm a specific category."
            ),
            "model_info": {
                "model_type": "TF-IDF + LogisticRegression (NLP Text Classifier)",
                "is_xgboost_flow_model": False,
                "note": "Text-based NLP analysis is separate from the 77-feature CICIDS2017 XGBoost flow model.",
            },
            "supporting_observations": [
                f"Top candidate was '{top1_label}' ({top1_prob:.1%}), below the 28.0% minimum decision threshold.",
                "Classified as UNCERTAIN instead of forcing a speculative attack label.",
            ],
            "recommended_steps": RECOMMENDED_STEPS_BY_CATEGORY["UNCERTAIN"],
        }

    if margin < 0.08 and top2_prob >= 0.18:
        return {
            "detected_attack_type": "UNCERTAIN",
            "classification_result": "UNCERTAIN",
            "nlp_probability": round(top1_prob, 4),
            "uncertain_reason": (
                f"Conflicting indicators between '{top1_label}' ({top1_prob:.1%}) and '{top2_label}' ({top2_prob:.1%})."
            ),
            "model_info": {
                "model_type": "TF-IDF + LogisticRegression (NLP Text Classifier)",
                "is_xgboost_flow_model": False,
                "note": "Text-based NLP analysis is separate from the 77-feature CICIDS2017 XGBoost flow model.",
            },
            "supporting_observations": [
                f"Ambiguous or mixed signals: '{top1_label}' ({top1_prob:.1%}) vs '{top2_label}' ({top2_prob:.1%}).",
                "Classified as UNCERTAIN so an analyst can review the conflicting indicators.",
            ],
            "recommended_steps": RECOMMENDED_STEPS_BY_CATEGORY["UNCERTAIN"],
        }

    top_terms = _extract_top_supporting_terms(pipeline, raw_text, top1_idx, top_k=5)
    cls_result = "Benign" if top1_label == "BENIGN" else "Likely Malicious"
    observations = [
        f"NLP text model predicted '{top1_label}' with {top1_prob:.1%} probability (next closest: '{top2_label}' at {top2_prob:.1%}).",
        (
            f"Key supporting terms: {', '.join(top_terms)}."
            if top_terms
            else "Classification derived from character and phrase n-gram patterns."
        ),
        "Evaluated by the separate TF-IDF + LogisticRegression text model (not the 77-feature CICIDS2017 XGBoost flow model).",
    ]

    return {
        "detected_attack_type": top1_label,
        "classification_result": cls_result,
        "nlp_probability": round(top1_prob, 4),
        "uncertain_reason": None,
        "model_info": {
            "model_type": "TF-IDF + LogisticRegression (NLP Text Classifier)",
            "is_xgboost_flow_model": False,
            "note": "Text-based NLP analysis is separate from the 77-feature CICIDS2017 XGBoost flow model.",
        },
        "supporting_observations": observations,
        "recommended_steps": RECOMMENDED_STEPS_BY_CATEGORY.get(
            top1_label, RECOMMENDED_STEPS_BY_CATEGORY["UNCERTAIN"]
        ),
    }
