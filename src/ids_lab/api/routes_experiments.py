
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any
import uuid

from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile

from ids_lab.detection.metrics import experiments_charts, experiments_summary
from ids_lab.db.experiment_store import (
    mark_feature_done,
    mark_inference_done,
    mark_run_failed,
    now_iso,
    patch_run,
    recent_runs,
    upsert_experiment_run,
)
from pipeline.pcap_to_features import convert_pcap_to_csv
from pipeline.run_inference import run_inference
from ids_lab.core.config import (
    BINARY_MODEL_PATH,
    BINARY_SCALER_PATH,
    BINARY_FEATURE_COLS_PATH,
    MULTICLASS_MODEL_PATH,
    MULTICLASS_SCALER_PATH,
    MULTICLASS_FEATURE_COLS_PATH,
    MULTICLASS_LABEL_ENCODER_PATH,
    LABEL_MAP_PATH,
    MULTICLASS_THRESHOLDS_PATH,
)

router = APIRouter(prefix="/api/experiments", tags=["experiments"])
BASE_DIR = Path(os.getenv("IDS_BASE_DIR", "/opt/ids-lab"))
UPLOAD_RUN_DIR = BASE_DIR / "data" / "input_pcaps" / "uploaded"
FEATURES_DIR = BASE_DIR / "data" / "features"
PRED_DIR = BASE_DIR / "data" / "predictions"
RUN_LOG_DIR = BASE_DIR / "data" / "logs" / "runs"
KEEP_RUN_ARTIFACTS = os.getenv("IDS_KEEP_RUN_ARTIFACTS", "false").lower() == "true"
WRITE_RUN_SUMMARY_JSON = os.getenv("IDS_WRITE_RUN_SUMMARY_JSON", "false").lower() == "true"


def _gen_run_id() -> str:
    return f"RUN-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"


def _infer_label_from_filename(name: str) -> str:
    stem = Path(name).stem.split("__")[0].strip().lower()
    stem = stem.replace("-", "_").replace(" ", "_")
    return stem or "uploaded"


def _parse_json_from_text(text: str) -> dict:
    payload = (text or "").strip()
    if not payload:
        return {}
    start = payload.find("{")
    end = payload.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return {}
    try:
        return json.loads(payload[start : end + 1])
    except Exception:
        return {}


def _delete_file(path: Path) -> None:
    try:
        if path.exists():
            path.unlink()
    except Exception:
        pass


def _run_uploaded_experiment(pcap_path: Path, target: str, execute_action: bool) -> dict[str, Any]:
    required_dirs = [FEATURES_DIR, PRED_DIR]
    if WRITE_RUN_SUMMARY_JSON:
        required_dirs.append(RUN_LOG_DIR)
    for path in required_dirs:
        path.mkdir(parents=True, exist_ok=True)

    run_id = _gen_run_id()
    inferred_label = _infer_label_from_filename(pcap_path.name)
    pcap_size_mb = round(pcap_path.stat().st_size / (1024.0 * 1024.0), 3)
    tier = "small" if pcap_size_mb < 200.0 else "medium" if pcap_size_mb <= 2048.0 else "large"

    meta = {
        "run_id": run_id,
        "scenario": inferred_label,
        "src_ip": "",
        "dst_ip": "",
        "pcap_file": pcap_path.name,
        "pcap_size_bytes": pcap_path.stat().st_size,
        "packet_count": None,
    }

    features_csv = FEATURES_DIR / f"{run_id}.csv"
    prediction_json = PRED_DIR / f"{run_id}.prediction.json"
    decision_json = PRED_DIR / f"{run_id}.decision.json"

    upsert_experiment_run(meta)
    patch_run(
        run_id,
        {
            "expected_label": inferred_label,
            "affected_asset": target,
            "processing_stage": "uploaded",
            "progress_pct": 5,
            "run_status": "processing",
            "t_scp_end": now_iso(),
        },
    )

    try:
        patch_run(run_id, {"processing_stage": "processing", "progress_pct": 15})
        convert_pcap_to_csv(str(pcap_path), str(features_csv))

        mark_feature_done(run_id)
        patch_run(run_id, {"processing_stage": "processing", "progress_pct": 45})

        prediction = run_inference(
            input_csv=str(features_csv),
            binary_model_path=str(BINARY_MODEL_PATH),
            binary_scaler_path=str(BINARY_SCALER_PATH) if BINARY_SCALER_PATH.exists() else None,
            feature_cols_path=str(BINARY_FEATURE_COLS_PATH),
            multiclass_model_path=str(MULTICLASS_MODEL_PATH) if MULTICLASS_MODEL_PATH.exists() else None,
            multiclass_scaler_path=str(MULTICLASS_SCALER_PATH) if MULTICLASS_SCALER_PATH.exists() else None,
            multiclass_feature_cols_path=str(MULTICLASS_FEATURE_COLS_PATH) if MULTICLASS_FEATURE_COLS_PATH.exists() else None,
            label_encoder_path=str(MULTICLASS_LABEL_ENCODER_PATH) if MULTICLASS_LABEL_ENCODER_PATH.exists() else None,
            label_map_path=str(LABEL_MAP_PATH) if LABEL_MAP_PATH.exists() else None,
            multiclass_thresholds_path=str(MULTICLASS_THRESHOLDS_PATH) if MULTICLASS_THRESHOLDS_PATH.exists() else None,
            multiclass_max_windows=512,
        )
        prediction_json.write_text(json.dumps(prediction, ensure_ascii=False, indent=2), encoding="utf-8")

        mark_inference_done(run_id, prediction)
        patch_run(run_id, {"processing_stage": "merging", "progress_pct": 75})

        decide_cmd = [
            sys.executable,
            str(BASE_DIR / "scripts" / "decide_and_respond.py"),
            "--prediction-json", str(prediction_json),
            "--output-json", str(decision_json),
            "--target", target,
            "--src-ip", prediction.get("top_src_ip") or "",
            "--run-id", run_id,
        ]
        if execute_action:
            decide_cmd.append("--execute-action")
        decide_res = subprocess.run(decide_cmd, text=True, capture_output=True, check=False)
        if decide_res.returncode != 0:
            raise RuntimeError(f"Decision failed: {(decide_res.stderr or decide_res.stdout).strip()[:3000]}")

        decision = json.loads(decision_json.read_text(encoding="utf-8"))
        action_result = decision.get("action_result") or "none"
        pred_binary = "attack" if decision.get("pred_is_attack") == 1 else "benign"
        output_paths = {"features_csv": str(features_csv)}
        if KEEP_RUN_ARTIFACTS:
            output_paths.update(
                {
                    "prediction_json": str(prediction_json),
                    "decision_json": str(decision_json),
                }
            )

        patch_run(
            run_id,
            {
                "predicted_binary": pred_binary,
                "predicted_label": decision.get("pred_label") or prediction.get("multiclass_label"),
                "binary_confidence": decision.get("confidence"),
                "multiclass_confidence": prediction.get("multiclass_confidence"),
                "threshold_level": decision.get("threshold_level"),
                "policy_reason": decision.get("policy_reason"),
                "decision": decision.get("decision"),
                "playbook_id": decision.get("playbook_id"),
                "action_result": action_result,
                "output_paths": json.dumps(output_paths, ensure_ascii=False),
                "processing_stage": "done",
                "progress_pct": 100,
                "run_status": "completed",
            },
        )

        summary = {
            "ok": True,
            "run_id": run_id,
            "pcap_name": pcap_path.name,
            "file_size_mb": pcap_size_mb,
            "file_size_tier": tier,
            "pred_label": decision.get("pred_label") or prediction.get("multiclass_label"),
            "confidence": decision.get("confidence"),
            "threshold_level": decision.get("threshold_level"),
            "policy_reason": decision.get("policy_reason"),
            "decision": decision.get("decision"),
            "playbook_id": decision.get("playbook_id"),
            "action_result": action_result,
        }
        if WRITE_RUN_SUMMARY_JSON:
            (RUN_LOG_DIR / f"{run_id}.json").write_text(
                json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        if not KEEP_RUN_ARTIFACTS:
            _delete_file(prediction_json)
            _delete_file(decision_json)
        return summary
    except Exception as exc:
        if not KEEP_RUN_ARTIFACTS:
            _delete_file(prediction_json)
            _delete_file(decision_json)
        msg = str(exc)
        mark_run_failed(run_id, msg)
        patch_run(run_id, {"processing_stage": "failed", "progress_pct": 100})
        raise


@router.get("/summary")
def get_summary():
    return experiments_summary()


@router.get("/runs")
def get_runs(limit: int = Query(default=100, ge=1, le=1000)):
    return {
        "items": recent_runs(limit=limit),
        "limit": limit,
    }


@router.get("/charts")
def get_charts():
    return experiments_charts()


@router.post("/upload-and-run")
async def upload_and_run(
    file: UploadFile = File(...),
    target: str = Form("target-01"),
    execute_action: bool = Form(False),
):
    if not file.filename or not file.filename.endswith(".pcap"):
        raise HTTPException(status_code=400, detail="Only .pcap files are accepted.")

    UPLOAD_RUN_DIR.mkdir(parents=True, exist_ok=True)
    original_name = Path(file.filename).name
    safe_stem = Path(original_name).stem.replace(" ", "_")
    suffix = Path(original_name).suffix
    run_token = datetime.utcnow().strftime("%Y%m%d%H%M%S") + "_" + uuid.uuid4().hex[:8]
    saved_name = f"{safe_stem}__{run_token}{suffix}"
    saved_path = UPLOAD_RUN_DIR / saved_name

    with saved_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)

    try:
        body = await asyncio.to_thread(_run_uploaded_experiment, saved_path, target, execute_action)
    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail={
                "error": "run_experiment failed",
                "saved_path": str(saved_path),
                "message": str(exc),
            },
        ) from exc

    return {
        "ok": True,
        "saved_path": str(saved_path),
        "run_result": body,
    }
