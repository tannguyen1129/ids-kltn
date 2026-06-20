from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(os.getenv("IDS_BASE_DIR", "/opt/ids-lab"))
PREFERRED_MODELS_DIR = BASE_DIR / "model-new"
FALLBACK_MODELS_DIR = BASE_DIR / "models"

_models_dir_env = os.getenv("IDS_MODELS_DIR", "").strip()
MODELS_DIR = Path(_models_dir_env) if _models_dir_env else PREFERRED_MODELS_DIR
if not MODELS_DIR.exists():
    MODELS_DIR = PREFERRED_MODELS_DIR if PREFERRED_MODELS_DIR.exists() else FALLBACK_MODELS_DIR


def _candidate_paths(*relative_paths: str) -> list[Path]:
    paths: list[Path] = []
    for rel in relative_paths:
        paths.append(MODELS_DIR / rel)
    if MODELS_DIR != FALLBACK_MODELS_DIR:
        for rel in relative_paths:
            paths.append(FALLBACK_MODELS_DIR / rel)
    return paths


def resolve_model_artifact(*relative_paths: str) -> Path:
    candidates = _candidate_paths(*relative_paths)
    for path in candidates:
        if path.exists():
            return path
    return candidates[0]
