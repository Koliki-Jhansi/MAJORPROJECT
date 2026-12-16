"""Dataset loading, inspection, stratified sampling, and leak-free preprocessing."""

from dataclasses import dataclass
import gc
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

# Metadata/identifier columns excluded from ML model features.
NON_FEATURE_COLUMNS = {
    "flow id",
    "source ip",
    "src ip",
    "srcip",
    "destination ip",
    "dst ip",
    "dstip",
    "source port",
    "src port",
    "sport",
    "timestamp",
    "stime",
    "ltime",
    "label",
    "attack_cat",
    "id",
}

# Redundant/duplicate columns in CICIDS2017 excluded from model training features.
REDUNDANT_FEATURE_COLUMNS = {
    "fwd header length.1",
}

# Target column priority: UNSW-NB15 multi-class ('attack_cat'), CICIDS2017 ('Label'), then binary ('label').
TARGET_CANDIDATES = ("attack_cat", "Attack_cat", "Label", "label")

BENIGN_LABELS = {"benign", "normal", "0"}

ATTACK_CATEGORY_MAP = {
    "benign": "Normal",
    "normal": "Normal",
    "ddos": "DDoS",
    "dos hulk": "DoS",
    "dos goldeneye": "DoS",
    "dos slowloris": "DoS",
    "dos slowhttptest": "DoS",
    "heartbleed": "DoS",
    "portscan": "Port Scanning",
    "port scan": "Port Scanning",
    "reconnaissance": "Port Scanning",
    "ftp-patator": "Brute Force",
    "ssh-patator": "Brute Force",
    "brute force": "Brute Force",
    "web attack - brute force": "Web Attack",
    "web attack - xss": "Web Attack",
    "web attack - sql injection": "Web Attack",
    "web attack": "Web Attack",
    "bot": "Botnet",
    "botnet": "Botnet",
    "infiltration": "Infiltration",
    "exploits": "Exploits",
    "fuzzers": "Fuzzers",
    "generic": "Generic",
}


def map_attack_category(raw_label: str) -> str:
    """Normalize dataset-specific label strings into canonical SOC attack categories."""
    cleaned = str(raw_label).strip()
    lowered = cleaned.lower()
    if lowered in ATTACK_CATEGORY_MAP:
        return ATTACK_CATEGORY_MAP[lowered]
    if "dos" in lowered and "ddos" not in lowered:
        return "DoS"
    if "ddos" in lowered:
        return "DDoS"
    if "web attack" in lowered or "sql" in lowered or "xss" in lowered:
        return "Web Attack"
    if "patator" in lowered or "brute" in lowered:
        return "Brute Force"
    if "scan" in lowered:
        return "Port Scanning"
    if "bot" in lowered:
        return "Botnet"
    if lowered in BENIGN_LABELS:
        return "Normal"
    return cleaned or "Suspicious"


@dataclass
class PreprocessedDataset:
    """Leak-free train/test split and fitted preprocessing transformers."""

    X_train: np.ndarray
    X_test: np.ndarray
    y_train: np.ndarray
    y_test: np.ndarray
    feature_columns: list[str]
    imputer: SimpleImputer
    scaler: StandardScaler
    label_encoder: LabelEncoder
    class_distribution: dict[str, int]
    total_rows_raw: int
    total_rows_cleaned: int
    duplicates_removed: int
    target_column: str
    train_support: dict[str, int]
    test_support: dict[str, int]


def find_available_target_columns(columns: Sequence[str]) -> list[str]:
    """Return candidate target label columns present in the provided column list."""
    col_map = {str(col).strip().lower(): str(col).strip() for col in columns}
    found: list[str] = []
    for candidate in TARGET_CANDIDATES:
        matched = col_map.get(candidate.lower())
        if matched and matched not in found:
            found.append(matched)
    return found


def find_label_column(
    df_or_columns: pd.DataFrame | Sequence[str],
    target_column: str | None = None,
) -> str:
    """Locate the requested or default target label column."""
    raw_cols = list(df_or_columns.columns) if isinstance(df_or_columns, pd.DataFrame) else list(df_or_columns)
    stripped_cols = [str(col).strip() for col in raw_cols]
    col_lookup = {col.lower(): col for col in stripped_cols}

    if target_column is not None:
        requested = target_column.strip()
        if requested in stripped_cols:
            return requested
        matched = col_lookup.get(requested.lower())
        if matched:
            return matched
        raise ValueError(
            f"Requested target_column '{target_column}' was not found. "
            f"Available columns: {stripped_cols}"
        )

    for candidate in TARGET_CANDIDATES:
        matched = col_lookup.get(candidate.lower())
        if matched:
            return matched

    raise ValueError(
        "Dataset is missing a target label column ('Label', 'attack_cat', or 'label')."
    )


def inspect_csv_file(
    csv_path: str | Path,
    chunk_size: int = 50000,
    relative_to: Path | None = None,
) -> dict[str, Any]:
    """Inspect a CSV dataset in memory-safe chunks and report schema & class distribution."""
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"CSV file not found: {path}")

    rel_path = (
        path.resolve().relative_to(relative_to.resolve()).as_posix()
        if relative_to is not None
        else path.name
    )

    size_bytes = path.stat().st_size
    if size_bytes == 0:
        return {
            "filename": path.name,
            "relative_path": rel_path,
            "file_size_bytes": 0,
            "file_size_mb": 0.0,
            "row_count": 0,
            "column_names": [],
            "column_count": 0,
            "available_target_columns": [],
            "target_column": None,
            "class_distribution": {},
            "error": "CSV file is empty.",
        }

    header_df = pd.read_csv(path, nrows=0)
    raw_columns = [str(c) for c in header_df.columns]
    clean_columns = [c.strip() for c in raw_columns]
    available_targets = find_available_target_columns(clean_columns)
    default_target = available_targets[0] if available_targets else None

    # Map clean target name back to exact raw CSV column header for usecols.
    raw_target_col = None
    if default_target is not None:
        idx = clean_columns.index(default_target)
        raw_target_col = raw_columns[idx]

    row_count = 0
    class_counts: dict[str, int] = {}
    use_col = raw_target_col or (raw_columns[0] if raw_columns else None)

    if use_col is not None:
        for chunk in pd.read_csv(path, usecols=[use_col], chunksize=chunk_size, low_memory=False):
            row_count += len(chunk)
            if raw_target_col is not None:
                series = chunk[raw_target_col].fillna("Missing").astype(str).str.strip()
                for label, cnt in series.value_counts().items():
                    key = str(label) if str(label) else "Empty"
                    class_counts[key] = class_counts.get(key, 0) + int(cnt)

    return {
        "filename": path.name,
        "relative_path": rel_path,
        "file_size_bytes": int(size_bytes),
        "file_size_mb": round(size_bytes / (1024 * 1024), 4),
        "row_count": int(row_count),
        "column_names": clean_columns,
        "column_count": len(clean_columns),
        "available_target_columns": available_targets,
        "target_column": default_target,
        "class_distribution": class_counts,
        "error": None,
    }


def _resolve_csv_paths(dataset_input: str | Path | Sequence[str | Path]) -> list[Path]:
    """Normalize single file, directory, or list of CSV paths into validated Path objects."""
    if isinstance(dataset_input, (str, Path)):
        path = Path(dataset_input)
        if not path.exists():
            raise FileNotFoundError(f"Dataset path not found: {path}")
        if path.is_dir():
            csv_files = sorted(path.rglob("*.csv"))
            if not csv_files:
                raise FileNotFoundError(f"No CSV files found inside directory: {path}")
            return csv_files
        if path.suffix.lower() != ".csv":
            raise ValueError(f"Unsupported dataset format '{path.suffix}'; expected .csv.")
        return [path]

    paths = [Path(p) for p in dataset_input]
    if not paths:
        raise ValueError("At least one CSV dataset path must be provided.")
    for p in paths:
        if not p.is_file():
            raise FileNotFoundError(f"Dataset file not found: {p}")
        if p.suffix.lower() != ".csv":
            raise ValueError(f"Unsupported dataset format '{p.suffix}'; expected .csv.")
    return paths


def _compute_stratified_quotas(
    class_counts: dict[str, int],
    max_rows: int,
    rare_preserve_threshold: int = 50,
) -> dict[str, int]:
    """Allocate per-class quotas without replacement, preserving 100% of rare classes (<50)."""
    total = sum(class_counts.values())
    if total <= max_rows:
        return dict(class_counts)

    quotas: dict[str, int] = {}
    rare_classes = {cls: cnt for cls, cnt in class_counts.items() if cnt < rare_preserve_threshold}
    abundant_classes = {
        cls: cnt for cls, cnt in class_counts.items() if cnt >= rare_preserve_threshold
    }

    # Include 100% of available real records for classes with fewer than rare_preserve_threshold.
    for cls, count in rare_classes.items():
        quotas[cls] = count

    remaining_budget = max(0, max_rows - sum(quotas.values()))
    abundant_total = sum(abundant_classes.values())
    if not abundant_classes or remaining_budget == 0 or abundant_total == 0:
        return quotas

    sorted_abundant = sorted(abundant_classes.items(), key=lambda kv: kv[1])
    for idx, (cls, count) in enumerate(sorted_abundant):
        remaining_classes = len(sorted_abundant) - idx
        if idx == len(sorted_abundant) - 1:
            quotas[cls] = min(count, max(1, remaining_budget))
            break
        proportional = int(round((count / abundant_total) * (max_rows - sum(rare_classes.values()))))
        floor = min(count, 2)
        cap = max(floor, remaining_budget - (remaining_classes - 1))
        alloc = min(count, max(floor, proportional), cap)
        quotas[cls] = alloc
        remaining_budget -= alloc

    return quotas


def load_csv_datasets_stratified(
    dataset_input: str | Path | Sequence[str | Path],
    target_column: str | None = None,
    max_rows: int | None = None,
    chunk_size: int = 50000,
    random_state: int = 42,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load one or more CSV datasets using memory-safe chunked stratified sampling."""
    csv_paths = _resolve_csv_paths(dataset_input)
    resolved_target: str | None = None
    raw_target_per_file: dict[Path, str] = {}
    total_source_rows = 0
    global_class_counts: dict[str, int] = {}

    # Pass 1: inspect headers and count class distribution in chunks (target column only).
    for path in csv_paths:
        if path.stat().st_size == 0:
            raise ValueError(f"Dataset CSV '{path.name}' is empty.")
        header_df = pd.read_csv(path, nrows=0)
        raw_cols = [str(c) for c in header_df.columns]
        clean_cols = [c.strip() for c in raw_cols]
        target_name = find_label_column(clean_cols, target_column=target_column)
        if resolved_target is None:
            resolved_target = target_name
        raw_target_col = raw_cols[clean_cols.index(target_name)]
        raw_target_per_file[path] = raw_target_col

        for chunk in pd.read_csv(path, usecols=[raw_target_col], chunksize=chunk_size, low_memory=False):
            total_source_rows += len(chunk)
            labels = chunk[raw_target_col].fillna("").astype(str).str.strip()
            labels = labels[labels != ""]
            for lbl, cnt in labels.value_counts().items():
                key = str(lbl)
                global_class_counts[key] = global_class_counts.get(key, 0) + int(cnt)

    if total_source_rows == 0 or not global_class_counts:
        raise ValueError("Dataset contains no valid labeled rows.")

    if max_rows is None or total_source_rows <= max_rows:
        frames = []
        for path in csv_paths:
            df_part = pd.read_csv(path, low_memory=False)
            df_part.columns = [str(c).strip() for c in df_part.columns]
            frames.append(df_part)
        combined = pd.concat(frames, ignore_index=True)
        return combined, {
            "sampled": False,
            "total_source_rows": int(total_source_rows),
            "sampled_rows": int(len(combined)),
            "target_column": resolved_target,
            "source_files": [p.name for p in csv_paths],
        }

    # Pass 2: stream chunks and collect stratified sample up to per-class quotas.
    quotas = _compute_stratified_quotas(global_class_counts, max_rows=max_rows)
    collected_per_class: dict[str, list[pd.DataFrame]] = {cls: [] for cls in quotas}
    remaining_per_class = dict(quotas)

    for file_idx, path in enumerate(csv_paths):
        if sum(remaining_per_class.values()) <= 0:
            break
        raw_target_col = raw_target_per_file[path]
        for chunk_idx, chunk in enumerate(
            pd.read_csv(path, chunksize=chunk_size, low_memory=False)
        ):
            if sum(remaining_per_class.values()) <= 0:
                break
            chunk.columns = [str(c).strip() for c in chunk.columns]
            target_clean = resolved_target
            chunk[target_clean] = chunk[target_clean].fillna("").astype(str).str.strip()
            chunk = chunk[chunk[target_clean] != ""]

            for cls, rem in list(remaining_per_class.items()):
                if rem <= 0:
                    continue
                cls_rows = chunk[chunk[target_clean] == cls]
                if cls_rows.empty:
                    continue
                cls_total = max(1, global_class_counts[cls])
                # Proportional chunk draw plus slight buffer, capped at remaining quota.
                take_n = min(
                    rem,
                    len(cls_rows),
                    max(1, int(np.ceil((len(cls_rows) / cls_total) * quotas[cls]))),
                )
                sampled_cls = cls_rows.sample(
                    n=take_n,
                    replace=False,
                    random_state=random_state + file_idx * 1000 + chunk_idx,
                ).copy()
                collected_per_class[cls].append(sampled_cls)
                remaining_per_class[cls] -= len(sampled_cls)

    sampled_frames = [
        part for parts in collected_per_class.values() for part in parts if not part.empty
    ]
    collected_per_class.clear()
    if not sampled_frames:
        raise ValueError("Stratified sampling produced no rows.")

    combined = pd.concat(sampled_frames, ignore_index=True, copy=False)
    del sampled_frames
    rng = np.random.default_rng(random_state)
    combined = combined.iloc[rng.permutation(len(combined))].reset_index(drop=True)
    gc.collect()
    sampled_class_counts = {
        str(k): int(v) for k, v in combined[resolved_target].value_counts().to_dict().items()
    }
    return combined, {
        "sampled": True,
        "sampling_strategy": "stratified_without_replacement_rare_preserved",
        "rare_preserve_threshold": 50,
        "total_source_rows": int(total_source_rows),
        "sampled_rows": int(len(combined)),
        "target_column": resolved_target,
        "source_files": [p.name for p in csv_paths],
        "original_class_counts": global_class_counts,
        "sampled_class_counts": sampled_class_counts,
        "class_quotas": quotas,
    }


def load_csv_dataset(csv_path: str | Path, max_rows: int | None = None) -> pd.DataFrame:
    """Load one CSV file or directory of CSV files (backwards-compatible helper)."""
    df, _ = load_csv_datasets_stratified(csv_path, max_rows=max_rows)
    return df


def inspect_dataset(df: pd.DataFrame, target_column: str | None = None) -> dict[str, Any]:
    """Summarize DataFrame columns, shape, missing values, and class distribution."""
    label_col = find_label_column(df, target_column=target_column)
    labels = df[label_col].astype(str).str.strip()
    class_dist = {str(k): int(v) for k, v in labels.value_counts().to_dict().items()}
    return {
        "rows": int(len(df)),
        "columns": int(len(df.columns)),
        "column_names": list(df.columns),
        "label_column": label_col,
        "available_target_columns": find_available_target_columns(list(df.columns)),
        "missing_values_total": int(df.isna().sum().sum()),
        "duplicate_rows": int(df.duplicated().sum()),
        "class_distribution": class_dist,
    }


def preprocess_dataset(
    df: pd.DataFrame,
    test_size: float = 0.2,
    random_state: int = 42,
    target_column: str | None = None,
) -> PreprocessedDataset:
    """Clean, split, and transform dataset without train-test data leakage or excess copies."""
    raw_rows = len(df)
    clean_cols = [str(col).strip() for col in df.columns]
    label_col = find_label_column(clean_cols, target_column=target_column)
    raw_label_col = df.columns[clean_cols.index(label_col)]

    y_series = df[raw_label_col].fillna("").astype(str).str.strip()
    valid_mask = y_series != ""
    if not valid_mask.any():
        raise ValueError("Dataset has no rows with valid target labels.")

    # Exclude target column, metadata/alternate label columns, and known redundant features.
    candidate_pairs = [
        (raw_col, clean_col)
        for raw_col, clean_col in zip(df.columns, clean_cols)
        if clean_col != label_col
        and clean_col.lower() not in NON_FEATURE_COLUMNS
        and clean_col.lower() not in REDUNDANT_FEATURE_COLUMNS
    ]
    if not candidate_pairs:
        raise ValueError("No valid feature columns remain after excluding metadata/label columns.")

    raw_feat_cols = [pair[0] for pair in candidate_pairs]
    clean_feat_cols = [pair[1] for pair in candidate_pairs]

    # Single-slice extraction instead of copying the entire source DataFrame multiple times.
    feature_df = df.loc[valid_mask, raw_feat_cols].copy()
    feature_df.columns = clean_feat_cols
    y_valid = y_series.loc[valid_mask]

    feature_df.replace([np.inf, -np.inf], np.nan, inplace=True)

    # Encode non-numeric columns in original float64 precision BEFORE deduplication
    # so genuinely distinct original records are never discarded by float32 rounding.
    for col in feature_df.columns:
        if not pd.api.types.is_numeric_dtype(feature_df[col]):
            converted = pd.to_numeric(feature_df[col], errors="coerce")
            if converted.notna().sum() >= max(1, int(0.5 * len(feature_df))):
                feature_df[col] = converted.astype(np.float64)
            else:
                feature_df[col] = (
                    feature_df[col].astype("category").cat.codes.replace(-1, np.nan).astype(np.float64)
                )

    # Deduplicate only genuine full-row duplicates in original source precision.
    feature_df["_tmp_target_"] = y_valid.values
    before_dedup = len(feature_df)
    feature_df = feature_df.drop_duplicates().reset_index(drop=True)
    duplicates_removed = before_dedup - len(feature_df)

    y_raw = feature_df.pop("_tmp_target_").to_numpy()

    valid_feature_cols = [col for col in feature_df.columns if feature_df[col].notna().any()]
    if not valid_feature_cols:
        raise ValueError("All feature columns contain only missing/invalid values.")
    if len(valid_feature_cols) != len(feature_df.columns):
        feature_df = feature_df[valid_feature_cols]

    class_counts = pd.Series(y_raw).value_counts()
    if len(class_counts) < 2:
        raise ValueError(
            f"Target column '{label_col}' has only 1 unique class; at least 2 classes are required for training."
        )
    class_distribution = {str(k): int(v) for k, v in class_counts.to_dict().items()}
    total_rows_cleaned = len(feature_df)

    # Use stratified split whenever every class has at least 2 samples.
    can_stratify = bool((class_counts >= 2).all())
    X_train_df, X_test_df, y_train_raw, y_test_raw = train_test_split(
        feature_df,
        y_raw,
        test_size=test_size,
        random_state=random_state,
        stratify=y_raw if can_stratify else None,
    )
    del feature_df, y_raw, y_series
    gc.collect()

    # Fit imputer, scaler, and label encoder ONLY on training split to avoid leakage.
    imputer = SimpleImputer(strategy="median")
    X_train_imp = imputer.fit_transform(X_train_df).astype(np.float32, copy=False)
    X_test_imp = imputer.transform(X_test_df).astype(np.float32, copy=False)
    del X_train_df, X_test_df
    gc.collect()

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train_imp).astype(np.float32, copy=False)
    X_test_scaled = scaler.transform(X_test_imp).astype(np.float32, copy=False)
    del X_train_imp, X_test_imp
    gc.collect()

    label_encoder = LabelEncoder()
    y_train = label_encoder.fit_transform(y_train_raw)
    known_classes = set(label_encoder.classes_)
    y_test_safe = np.array(
        [lbl if lbl in known_classes else label_encoder.classes_[0] for lbl in y_test_raw]
    )
    y_test = label_encoder.transform(y_test_safe)

    train_support = {str(lbl): 0 for lbl in label_encoder.classes_}
    for lbl_val, cnt in pd.Series(y_train_raw).value_counts().items():
        if str(lbl_val) in train_support:
            train_support[str(lbl_val)] = int(cnt)

    test_support = {str(lbl): 0 for lbl in label_encoder.classes_}
    for lbl_val, cnt in pd.Series(y_test_raw).value_counts().items():
        if str(lbl_val) in test_support:
            test_support[str(lbl_val)] = int(cnt)

    return PreprocessedDataset(
        X_train=X_train_scaled,
        X_test=X_test_scaled,
        y_train=y_train,
        y_test=y_test,
        feature_columns=valid_feature_cols,
        imputer=imputer,
        scaler=scaler,
        label_encoder=label_encoder,
        class_distribution=class_distribution,
        total_rows_raw=raw_rows,
        total_rows_cleaned=total_rows_cleaned,
        duplicates_removed=duplicates_removed,
        target_column=label_col,
        train_support=train_support,
        test_support=test_support,
    )
