from __future__ import annotations

import os
from pathlib import Path

from ids_lab.core.artifacts import BASE_DIR, MODELS_DIR, resolve_model_artifact

DATA_DIR = BASE_DIR / "data"
LOG_DIR = BASE_DIR / "logs"

PCAP_DIR = BASE_DIR / "pcap"
INCOMING_DIR = PCAP_DIR / "incoming"
PROCESSING_DIR = PCAP_DIR / "processing"
DONE_DIR = PCAP_DIR / "done"
FAILED_DIR = PCAP_DIR / "failed"
FEATURES_DIR = PCAP_DIR / "features"

PIPELINE_DIR = BASE_DIR / "pipeline"
ANSIBLE_DIR = BASE_DIR / "ansible"

DB_PATH = Path(os.getenv("IDS_DB_PATH", str(DATA_DIR / "ids_lab.db")))

# --- Model artifacts -------------------------------------------------------
# Binary and multiclass pipelines each have their OWN scaler, feature set and
# label encoder (see docs/kltn-pipeline-training.ipynb). The current artifacts
# in model-new/ are listed first; older names kept as fallbacks for older runs.
BINARY_MODEL_PATH = resolve_model_artifact(
    "binary/binary-model.pkl",
    "binary/XGBoost_binary.joblib",
    "XGBoost_binary.joblib",
    "XGBoost_binary.pkl",
)
MULTICLASS_MODEL_PATH = resolve_model_artifact(
    "multiclass/mutil-model.pkl",
    "multiclass/XGBoost_multiclass.joblib",
    "XGBoost_multiclass.joblib",
    "XGBoost_multiclass.pkl",
)
# Binary training used RobustScaler (cfg_bin.scaler_type="robust").
BINARY_SCALER_PATH = resolve_model_artifact(
    "robust_scaler.pkl",
    "robust_scaler.joblib",
    "standard_scaler.joblib",
    "standard_scaler.pkl",
)
# Multiclass training used StandardScaler, exported as mstandard_scaler.
MULTICLASS_SCALER_PATH = resolve_model_artifact(
    "mstandard_scaler.pkl",
    "mstandard_scaler.joblib",
    "standard_scaler.joblib",
    "standard_scaler.pkl",
)
BINARY_FEATURE_COLS_PATH = resolve_model_artifact(
    "optimal_features_binary.json",
    "feature_cols.json",
)
MULTICLASS_FEATURE_COLS_PATH = resolve_model_artifact(
    "optimal_features_multiclass.json",
    "feature_cols.json",
)
BINARY_LABEL_ENCODER_PATH = resolve_model_artifact(
    "label_encoder_binary.pkl",
    "label_encoder_binary.joblib",
    "label_encoder.pkl",
    "label_encoder.joblib",
)
MULTICLASS_LABEL_ENCODER_PATH = resolve_model_artifact(
    "label_encoder_multiclass.pkl",
    "label_encoder_multiclass.joblib",
    "label_encoder.pkl",
    "label_encoder.joblib",
)
LABEL_MAP_PATH = resolve_model_artifact("multiclass_label_map.json")
MULTICLASS_THRESHOLDS_PATH = resolve_model_artifact("multiclass_thresholds.json")

# Backward-compatible aliases (older modules import these single names).
FEATURE_COLS_PATH = MULTICLASS_FEATURE_COLS_PATH
LABEL_ENCODER_PATH = MULTICLASS_LABEL_ENCODER_PATH

ANSIBLE_INVENTORY = ANSIBLE_DIR / "inventory.ini"
PLAYBOOK_MAP_PATH = ANSIBLE_DIR / "playbook_map.json"

API_HOST = os.getenv("IDS_API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("IDS_API_PORT", "8080"))
WORKER_INTERVAL_SECONDS = int(os.getenv("IDS_WORKER_INTERVAL", "5"))
AUTO_RESPOND = os.getenv("IDS_AUTO_RESPOND", "false").lower() in {"1", "true", "yes"}
DEFAULT_TARGET_HOST = os.getenv("IDS_DEFAULT_TARGET_HOST", "target-01")

# --- Auto-response safety (cooldown + rollback TTL, see mo_ta_lab §5.4) ------
# Skip a repeated respond playbook against the same source IP within this window.
ACTION_COOLDOWN_SECONDS = int(os.getenv("IDS_ACTION_COOLDOWN_SECONDS", "300"))
# How long an auto-applied block stays before the reaper releases it.
MITIGATION_TTL_SECONDS = int(os.getenv("IDS_MITIGATION_TTL_SECONDS", "3600"))
# Playbook used to roll a block back (best-effort, idempotent).
RELEASE_PLAYBOOK = os.getenv("IDS_RELEASE_PLAYBOOK", "playbooks/release_mitigation.yml")


def ensure_dirs() -> None:
    for path in [
        DATA_DIR,
        LOG_DIR,
        PCAP_DIR,
        INCOMING_DIR,
        PROCESSING_DIR,
        DONE_DIR,
        FAILED_DIR,
        FEATURES_DIR,
        MODELS_DIR,
        PIPELINE_DIR,
        ANSIBLE_DIR,
        ANSIBLE_DIR / "playbooks",
    ]:
        path.mkdir(parents=True, exist_ok=True)
