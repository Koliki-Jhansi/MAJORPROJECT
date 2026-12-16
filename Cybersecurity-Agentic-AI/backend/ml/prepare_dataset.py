"""Memory-efficient chunked dataset preparation and validation for CICIDS2017."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import threading
from typing import Any, Iterator, Sequence
import uuid

import numpy as np
import pandas as pd

from config import get_settings
from ml.preprocessing import NON_FEATURE_COLUMNS, find_label_column

DEFAULT_RARE_CLASS_THRESHOLD = 1000
_IN_PROCESS_PREPARE_LOCK = threading.Lock()


class PreparationInProgressError(RuntimeError):
    """Raised when a dataset preparation job is already running."""


@contextmanager
def _acquire_preparation_lock(lock_path: Path) -> Iterator[None]:
    """Acquire both an in-process lock and an exclusive lockfile without blocking."""
    if not _IN_PROCESS_PREPARE_LOCK.acquire(blocking=False):
        raise PreparationInProgressError(
            "A dataset preparation job is already running. Wait for it to finish."
        )

    lock_fd: int | None = None
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
            os.write(lock_fd, f"{os.getpid()}\n".encode("utf-8"))
        except FileExistsError as exc:
            raise PreparationInProgressError(
                "A dataset preparation lockfile is active. Another preparation job is running."
            ) from exc
        yield
    finally:
        if lock_fd is not None:
            try:
                os.close(lock_fd)
            except OSError:
                pass
            try:
                lock_path.unlink(missing_ok=True)
            except OSError:
                pass
        _IN_PROCESS_PREPARE_LOCK.release()


def normalize_cicids_label(raw_value: Any) -> str:
    """Normalize CICIDS2017 label strings (fixing encoding dashes and extra whitespace)."""
    if raw_value is None or (isinstance(raw_value, float) and np.isnan(raw_value)):
        return ""
    text = str(raw_value).strip()
    if not text or text.lower() == "nan":
        return ""

    text = text.replace("\ufffd", "-").replace("–", "-").replace("—", "-")
    text = re.sub(r"Web Attack\s*[\?\-]+\s*", "Web Attack - ", text, flags=re.IGNORECASE)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def validate_compatible_headers(
    csv_paths: Sequence[Path],
    target_column: str | None = None,
) -> tuple[list[str], list[str], str]:
    """Verify all CSV files share identical normalized column names and target column."""
    if not csv_paths:
        raise ValueError("No CSV files provided for preparation.")

    reference_cols: list[str] | None = None
    reference_file: str = ""
    resolved_target: str = ""

    for path in csv_paths:
        if not path.is_file():
            raise FileNotFoundError(f"CSV file not found: {path}")
        if path.stat().st_size == 0:
            raise ValueError(f"CSV file '{path.name}' is empty.")

        header_df = pd.read_csv(path, nrows=0)
        clean_cols = [str(col).strip() for col in header_df.columns]
        if len(clean_cols) != len(set(clean_cols)):
            raise ValueError(f"CSV file '{path.name}' contains duplicate column headers.")

        target_col = find_label_column(clean_cols, target_column=target_column)
        if reference_cols is None:
            reference_cols = clean_cols
            reference_file = path.name
            resolved_target = target_col
        else:
            if set(clean_cols) != set(reference_cols):
                missing = sorted(set(reference_cols) - set(clean_cols))
                extra = sorted(set(clean_cols) - set(reference_cols))
                raise ValueError(
                    f"Incompatible columns in '{path.name}' compared to '{reference_file}'. "
                    f"Missing: {missing}; Extra: {extra}"
                )

    assert reference_cols is not None
    feature_cols = [
        col
        for col in reference_cols
        if col != resolved_target and col.lower() not in NON_FEATURE_COLUMNS
    ]
    if not feature_cols:
        raise ValueError("No valid feature columns found after excluding metadata/target columns.")

    return reference_cols, feature_cols, resolved_target


def prepare_cicids_dataset(
    csv_paths: Sequence[str | Path],
    output_dir: str | Path | None = None,
    output_filename: str = "cicids2017_prepared.csv",
    target_column: str | None = None,
    chunk_size: int = 50000,
    deduplicate: bool = True,
    rare_class_threshold: int = DEFAULT_RARE_CLASS_THRESHOLD,
) -> dict[str, Any]:
    """Validate, clean, deduplicate, and atomically write combined CSV and report."""
    settings = get_settings()
    paths = [Path(p).resolve() for p in csv_paths]
    _ref_cols, feature_cols, resolved_target = validate_compatible_headers(
        paths, target_column=target_column
    )

    prepared_dir = (
        Path(output_dir).resolve()
        if output_dir is not None
        else (settings.resolved_dataset_dir / "prepared").resolve()
    )
    prepared_dir.mkdir(parents=True, exist_ok=True)
    lock_path = prepared_dir / ".prepare.lock"
    output_csv_path = prepared_dir / output_filename
    report_path = prepared_dir / "preparation_report.json"

    run_token = uuid.uuid4().hex[:10]
    tmp_csv_path = prepared_dir / f".{output_filename}.{run_token}.tmp"
    tmp_report_path = prepared_dir / f".preparation_report.{run_token}.tmp"

    with _acquire_preparation_lock(lock_path):
        try:
            # Pass 1: Compute global raw class counts in chunks to identify rare classes up front.
            raw_class_counts: dict[str, int] = {}
            total_raw_rows = 0
            invalid_label_rows = 0

            for path in paths:
                header_raw = [str(c) for c in pd.read_csv(path, nrows=0).columns]
                clean_map = {str(c).strip(): c for c in header_raw}
                raw_target_col = clean_map[resolved_target]

                for chunk in pd.read_csv(
                    path, usecols=[raw_target_col], chunksize=chunk_size, low_memory=False
                ):
                    total_raw_rows += len(chunk)
                    norm_labels = chunk[raw_target_col].map(normalize_cicids_label)
                    empty_mask = norm_labels == ""
                    invalid_label_rows += int(empty_mask.sum())
                    for lbl, cnt in norm_labels[~empty_mask].value_counts().items():
                        raw_class_counts[str(lbl)] = raw_class_counts.get(str(lbl), 0) + int(cnt)

            rare_classes = {
                cls for cls, cnt in raw_class_counts.items() if cnt < rare_class_threshold
            }

            # Pass 2: Stream chunks into a fresh staging temp CSV; atomically replace only on success.
            seen_hashes: set[int] = set()
            final_class_counts: dict[str, int] = {}
            final_rows = 0
            duplicate_rows_detected = 0
            duplicate_rows_removed = 0
            invalid_feature_rows_removed = 0
            nan_cells_detected = 0
            inf_cells_detected = 0
            wrote_header = False

            ordered_output_cols = feature_cols + [resolved_target]

            for path in paths:
                for chunk in pd.read_csv(path, chunksize=chunk_size, low_memory=False):
                    chunk.columns = [str(c).strip() for c in chunk.columns]
                    chunk = chunk[ordered_output_cols].copy()

                    chunk[resolved_target] = chunk[resolved_target].map(normalize_cicids_label)
                    chunk = chunk[chunk[resolved_target] != ""]
                    if chunk.empty:
                        continue

                    feat_block = chunk[feature_cols].apply(pd.to_numeric, errors="coerce")
                    inf_mask = np.isinf(feat_block.to_numpy(dtype=np.float64, copy=False))
                    inf_cells_detected += int(inf_mask.sum())
                    feat_block = feat_block.replace([np.inf, -np.inf], np.nan)
                    nan_cells_detected += int(feat_block.isna().sum().sum())

                    chunk[feature_cols] = feat_block

                    row_has_na = feat_block.isna().any(axis=1)
                    is_rare_row = chunk[resolved_target].isin(rare_classes)
                    enough_finite = feat_block.notna().sum(axis=1) >= max(1, len(feature_cols) // 2)
                    keep_mask = (~row_has_na) | (is_rare_row & enough_finite)
                    invalid_feature_rows_removed += int((~keep_mask).sum())
                    chunk = chunk[keep_mask]
                    if chunk.empty:
                        continue

                    row_hashes = pd.util.hash_pandas_object(chunk, index=False).to_numpy()
                    keep_indices: list[int] = []
                    for idx_pos, h_val in enumerate(row_hashes):
                        h_int = int(h_val)
                        if h_int in seen_hashes:
                            duplicate_rows_detected += 1
                            if deduplicate:
                                duplicate_rows_removed += 1
                                continue
                        else:
                            seen_hashes.add(h_int)
                        keep_indices.append(idx_pos)

                    if not keep_indices:
                        continue

                    cleaned_chunk = chunk.iloc[keep_indices]
                    final_rows += len(cleaned_chunk)
                    for lbl, cnt in cleaned_chunk[resolved_target].value_counts().items():
                        final_class_counts[str(lbl)] = final_class_counts.get(str(lbl), 0) + int(cnt)

                    cleaned_chunk.to_csv(
                        tmp_csv_path,
                        mode="w" if not wrote_header else "a",
                        header=not wrote_header,
                        index=False,
                    )
                    wrote_header = True

            if not wrote_header:
                pd.DataFrame(columns=ordered_output_cols).to_csv(tmp_csv_path, index=False)

            rare_classes_preserved = {
                cls: {
                    "before": raw_class_counts.get(cls, 0),
                    "after": final_class_counts.get(cls, 0),
                }
                for cls in sorted(rare_classes)
            }

            report: dict[str, Any] = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "source_files": [p.name for p in paths],
                "prepared_dataset_path": str(output_csv_path),
                "report_path": str(report_path),
                "target_column": resolved_target,
                "feature_count": len(feature_cols),
                "feature_columns": feature_cols,
                "redundant_columns_detected": (
                    ["Fwd Header Length.1"]
                    if "Fwd Header Length" in feature_cols and "Fwd Header Length.1" in feature_cols
                    else []
                ),
                "original_rows": int(total_raw_rows),
                "final_rows": int(final_rows),
                "duplicate_rows_detected": int(duplicate_rows_detected),
                "duplicate_rows_removed": int(duplicate_rows_removed),
                "invalid_label_rows_removed": int(invalid_label_rows),
                "invalid_feature_rows_removed": int(invalid_feature_rows_removed),
                "missing_values_detected": int(nan_cells_detected),
                "infinite_values_detected": int(inf_cells_detected),
                "class_distribution_before": raw_class_counts,
                "class_distribution_after": final_class_counts,
                "rare_class_threshold": rare_class_threshold,
                "rare_classes_preserved": rare_classes_preserved,
                "leakage_and_split_guidance": {
                    "deduplication_before_split": (
                        "Exact duplicate rows are removed before train/test splitting so identical flows "
                        "cannot appear in both training and evaluation sets."
                    ),
                    "transformer_fitting": (
                        "SimpleImputer(strategy='median') and StandardScaler() must be fit ONLY on "
                        "X_train after stratified train_test_split."
                    ),
                    "limitations": [
                        "CICIDS2017 exhibits severe class imbalance (e.g., BENIGN vs. Heartbleed/SQL Injection).",
                        "Stratified random split preserves class proportions but does not separate capture days; "
                        "cross-day evaluation on Monday-WorkingHours is recommended for benign FPR generalization.",
                        "Fwd Header Length.1 is identical to Fwd Header Length and is excluded during training.",
                    ],
                },
            }

            tmp_report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

            # Atomically promote staging files only after full pipeline completion.
            os.replace(tmp_csv_path, output_csv_path)
            os.replace(tmp_report_path, report_path)
            return report
        finally:
            tmp_csv_path.unlink(missing_ok=True)
            tmp_report_path.unlink(missing_ok=True)
