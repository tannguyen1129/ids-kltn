from __future__ import annotations

import csv
import ipaddress
import json
import logging
import os
import shlex
import shutil
import sqlite3
import subprocess
import sys
import time
import traceback
import uuid
from pathlib import Path
from typing import Any

from ids_lab.core.config import (
    BINARY_MODEL_PATH,
    BINARY_SCALER_PATH,
    BINARY_FEATURE_COLS_PATH,
    MULTICLASS_FEATURE_COLS_PATH,
    MULTICLASS_LABEL_ENCODER_PATH,
    LABEL_MAP_PATH,
    MULTICLASS_THRESHOLDS_PATH,
    MULTICLASS_MODEL_PATH,
    MULTICLASS_SCALER_PATH,
)
from ids_lab.db.experiment_store import (
    load_meta_for_pcap,
    upsert_experiment_run,
    mark_feature_done,
    mark_inference_done,
    patch_run,
    mark_review_done,
    mark_respond_done,
    mark_run_failed,
)
from ids_lab.detection.threshold_policy import (
    apply_threshold_policy,
    recommended_actions_for_threshold,
    resolve_attack_label,
)
from pipeline.pcap_to_features import convert_pcap_to_csv
from pipeline.run_inference import run_inference

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
logger = logging.getLogger("ids_lab.pcap_worker")

# =========================================================
# CONFIG
# =========================================================
BASE_DIR = Path(os.getenv("IDS_BASE_DIR", "/opt/ids-lab"))
DB_PATH = BASE_DIR / "data" / "ids_lab.db"

PCAP_DIR = BASE_DIR / "pcap"
INCOMING_DIR = PCAP_DIR / "incoming"
PROCESSING_DIR = PCAP_DIR / "processing"
DONE_DIR = PCAP_DIR / "done"
FAILED_DIR = PCAP_DIR / "failed"
FEATURES_DIR = PCAP_DIR / "features"

API_BASE = os.getenv("IDS_API_BASE", "http://127.0.0.1:8080")
DEFAULT_TARGET_HOST = os.getenv("IDS_DEFAULT_TARGET_HOST", "target-01")
AUTO_ACTIONS = os.getenv("IDS_AUTO_ACTIONS", "true").lower() == "true"
POLL_INTERVAL_SEC = float(os.getenv("IDS_PCAP_POLL_INTERVAL_SEC", "2"))
MULTICLASS_MAX_WINDOWS = int(os.getenv("IDS_MULTICLASS_MAX_WINDOWS", "512"))
DELETE_DONE_PCAP = os.getenv("IDS_DELETE_DONE_PCAP", "false").lower() == "true"
DELETE_FEATURE_CSV = os.getenv("IDS_DELETE_FEATURE_CSV", "false").lower() == "true"
EXTRACT_SPLIT_ENABLED = os.getenv("IDS_EXTRACT_SPLIT_ENABLED", "true").lower() == "true"
EXTRACT_SPLIT_THRESHOLD_MB = float(os.getenv("IDS_EXTRACT_SPLIT_THRESHOLD_MB", "200"))
EXTRACT_SPLIT_CHUNK_MB = int(os.getenv("IDS_EXTRACT_SPLIT_CHUNK_MB", "64"))
EXTRACT_PARALLEL_WORKERS = int(os.getenv("IDS_EXTRACT_PARALLEL_WORKERS", str(max(2, min(8, os.cpu_count() or 2)))))
EXTRACT_TIMEOUT_SEC = int(os.getenv("IDS_EXTRACT_TIMEOUT_SEC", "900"))
FILTER_BY_META_ENDPOINT = os.getenv("IDS_FILTER_BY_META_ENDPOINT", "true").lower() == "true"
LIVE_REQUIRE_ATTACKER_SIGNAL = os.getenv("IDS_LIVE_REQUIRE_ATTACKER_SIGNAL", "false").lower() == "true"
LIVE_MIN_ATTACKER_SRC_ROWS = max(1, int(os.getenv("IDS_LIVE_MIN_ATTACKER_SRC_ROWS", "1")))
LIVE_MIN_EXTERNAL_SRC_TO_TARGET_ROWS = max(1, int(os.getenv("IDS_LIVE_MIN_EXTERNAL_SRC_TO_TARGET_ROWS", "1")))
LIVE_ENFORCE_ATTACKER_SOURCE_LIST = os.getenv("IDS_LIVE_ENFORCE_ATTACKER_SOURCE_LIST", "false").lower() == "true"
LIVE_ATTACKER_SOURCE_LIST_RAW = os.getenv("IDS_LIVE_ATTACKER_SOURCE_LIST", "")
EXCLUDE_CONTROL_SSH = os.getenv("IDS_EXCLUDE_CONTROL_SSH", "true").lower() == "true"
CONTROL_NODE_IP = os.getenv("IDS_CONTROL_NODE_IP", "160.19.158.60").strip()
TARGET_NODE_IP = os.getenv("IDS_TARGET_NODE_IP", "103.151.241.104").strip()

# =========================================================
# QUAN TRỌNG
# - Dùng wrapper pcap_to_features.py vì Feature_extraction.py không có CLI main
# - Wrapper nhận input/output rõ ràng và luôn tạo CSV theo tên mong đợi
# =========================================================
EXTRACT_CMD_TEMPLATE = os.getenv(
    "IDS_EXTRACT_CMD_TEMPLATE",
    f"{shlex.quote(sys.executable)} {shlex.quote(str(BASE_DIR / 'pipeline' / 'pcap_to_features.py'))} {{pcap}} {{csv}}",
)

DEFAULT_INFER_CMD_TEMPLATE = (
    f"{shlex.quote(sys.executable)} {shlex.quote(str(BASE_DIR / 'pipeline' / 'run_inference.py'))} {{csv}} "
    f"--binary-model {shlex.quote(str(BINARY_MODEL_PATH))} "
    f"--feature-cols {shlex.quote(str(BINARY_FEATURE_COLS_PATH))} "
    f"--multiclass-model {shlex.quote(str(MULTICLASS_MODEL_PATH))} "
    f"--multiclass-feature-cols {shlex.quote(str(MULTICLASS_FEATURE_COLS_PATH))} "
    f"--label-encoder {shlex.quote(str(MULTICLASS_LABEL_ENCODER_PATH))} "
    f"--multiclass-max-windows {MULTICLASS_MAX_WINDOWS}"
)
if MULTICLASS_THRESHOLDS_PATH.exists():
    DEFAULT_INFER_CMD_TEMPLATE += f" --multiclass-thresholds {shlex.quote(str(MULTICLASS_THRESHOLDS_PATH))}"
if LABEL_MAP_PATH.exists():
    DEFAULT_INFER_CMD_TEMPLATE += f" --label-map {shlex.quote(str(LABEL_MAP_PATH))}"

if BINARY_SCALER_PATH.exists():
    DEFAULT_INFER_CMD_TEMPLATE += f" --binary-scaler {shlex.quote(str(BINARY_SCALER_PATH))}"

if MULTICLASS_SCALER_PATH.exists():
    DEFAULT_INFER_CMD_TEMPLATE += f" --multiclass-scaler {shlex.quote(str(MULTICLASS_SCALER_PATH))}"

INFER_CMD_TEMPLATE = os.getenv(
    "IDS_INFER_CMD_TEMPLATE",
    DEFAULT_INFER_CMD_TEMPLATE,
)
INLINE_INFERENCE = "IDS_INFER_CMD_TEMPLATE" not in os.environ
INLINE_EXTRACT = "IDS_EXTRACT_CMD_TEMPLATE" not in os.environ


# =========================================================
# HELPER
# =========================================================
def ensure_dirs() -> None:
    for d in [INCOMING_DIR, PROCESSING_DIR, DONE_DIR, FAILED_DIR, FEATURES_DIR]:
        d.mkdir(parents=True, exist_ok=True)


def quote_path(path: Path) -> str:
    return shlex.quote(str(path))


def build_unique_processing_path(src: Path) -> Path:
    target = PROCESSING_DIR / src.name
    if not target.exists():
        return target
    suffix = uuid.uuid4().hex[:8]
    return PROCESSING_DIR / f"{src.stem}__{suffix}{src.suffix}"


def sidecar_meta_path(pcap_path: Path) -> Path:
    return pcap_path.with_suffix(".meta.json")


def file_size_mb(path: Path) -> float:
    try:
        return float(path.stat().st_size) / (1024.0 * 1024.0)
    except Exception:
        return 0.0


def should_use_split_extract(pcap_path: Path) -> bool:
    if not EXTRACT_SPLIT_ENABLED:
        return False
    if EXTRACT_SPLIT_THRESHOLD_MB <= 0:
        return True
    return file_size_mb(pcap_path) >= EXTRACT_SPLIT_THRESHOLD_MB


def _clean_ip(value: Any) -> str:
    text = str(value or "").strip()
    return text


def _is_live_capture(meta: dict[str, Any]) -> bool:
    scenario = str(meta.get("scenario") or "").strip().lower()
    return scenario.startswith("live")


def _parse_ip_csv(raw: str) -> set[str]:
    out: set[str] = set()
    for chunk in str(raw or "").split(","):
        ip = chunk.strip()
        if not ip:
            continue
        try:
            out.add(str(ipaddress.ip_address(ip)))
        except Exception:
            continue
    return out


LIVE_ATTACKER_SOURCE_LIST = _parse_ip_csv(LIVE_ATTACKER_SOURCE_LIST_RAW)


def _expected_attacker_sources(meta: dict[str, Any]) -> set[str]:
    expected: set[str] = set()
    # If explicit attacker source list is configured, prioritize that list for live guard.
    if LIVE_ATTACKER_SOURCE_LIST:
        expected |= set(LIVE_ATTACKER_SOURCE_LIST)

    meta_src = _clean_ip(meta.get("src_ip"))
    if meta_src:
        meta_sources = _parse_ip_csv(meta_src)
        if expected:
            # Keep only configured sources when both are present.
            expected &= meta_sources
            if not expected:
                expected = set(LIVE_ATTACKER_SOURCE_LIST)
        else:
            expected |= meta_sources

    cleaned: set[str] = set()
    for ip in expected:
        if ip and ip not in {CONTROL_NODE_IP, TARGET_NODE_IP}:
            cleaned.add(ip)
    return cleaned


def _is_external_to_target_signal(row_src: str, row_dst: str, *, target_ip: str) -> bool:
    if not target_ip:
        return False
    if row_dst != target_ip:
        return False
    if not row_src:
        return False
    if row_src in {target_ip, CONTROL_NODE_IP}:
        return False
    return True


def _is_management_ssh_flow(row_src: str, row_dst: str, row_src_port: str, row_dst_port: str, *, target_ip: str) -> bool:
    if not EXCLUDE_CONTROL_SSH:
        return False
    if not CONTROL_NODE_IP or not target_ip:
        return False
    if "22" not in {row_src_port, row_dst_port}:
        return False
    pair = {row_src, row_dst}
    return CONTROL_NODE_IP in pair and target_ip in pair


def _build_no_signal_result(
    csv_path: Path,
    *,
    expected_attacker_sources: set[str],
    attacker_src_hits: int,
    external_src_hits_to_target: int,
    n_windows: int,
) -> dict[str, Any]:
    expected_sources = ", ".join(sorted(expected_attacker_sources)) if expected_attacker_sources else "n/a"
    return {
        "input_csv": str(csv_path),
        "n_windows": int(max(0, n_windows)),
        "binary_attack_confidence": 0.0,
        "top_window_attack_probability": 0.0,
        "attack_window_ratio": 0.0,
        "binary_threshold": 0.5,
        "binary_decision": "benign",
        "top_src_ip": sorted(expected_attacker_sources)[0] if expected_attacker_sources else None,
        "top_dst_ip": None,
        "top_src_port": None,
        "top_dst_port": None,
        "multiclass_available": False,
        "multiclass_label": "no_signal",
        "multiclass_confidence": None,
        "decision_level": "low",
        "notes": [
            f"No-signal guard: expected attacker sources [{expected_sources}] appeared as source in {attacker_src_hits} rows (< {LIVE_MIN_ATTACKER_SRC_ROWS}).",
            f"No-signal guard: external->target rows={external_src_hits_to_target} (< {LIVE_MIN_EXTERNAL_SRC_TO_TARGET_ROWS}).",
            "Live run marked benign to avoid false positives from ambient/control traffic.",
        ],
    }


def filter_features_csv_for_meta_endpoints(csv_path: Path, meta: dict[str, Any]) -> dict[str, Any] | None:
    if not FILTER_BY_META_ENDPOINT:
        return None
    if not _is_live_capture(meta):
        return None

    meta_src = _clean_ip(meta.get("src_ip"))
    meta_dst = _clean_ip(meta.get("dst_ip")) or TARGET_NODE_IP
    if not meta_src or not meta_dst:
        if not meta_dst:
            return None

    tmp_path = csv_path.with_suffix(".filtered.tmp")
    total_rows = 0
    kept_rows = 0
    try:
        buffered_rows: list[dict[str, Any]] = []
        with csv_path.open("r", encoding="utf-8", newline="") as in_f:
            reader = csv.DictReader(in_f)
            fieldnames = list(reader.fieldnames or [])
            if "src_ip" not in fieldnames or "dst_ip" not in fieldnames:
                return None
            for row in reader:
                buffered_rows.append(row)
                total_rows += 1

        expected_attackers = _expected_attacker_sources(meta)
        target_ip = TARGET_NODE_IP or meta_dst

        # Pass 1: strict endpoint-pair match (A->B or B->A).
        strict_rows: list[dict[str, Any]] = []
        if meta_src:
            for row in buffered_rows:
                row_src = _clean_ip(row.get("src_ip"))
                row_dst = _clean_ip(row.get("dst_ip"))
                row_src_port = _clean_ip(row.get("src_port"))
                row_dst_port = _clean_ip(row.get("dst_port"))
                if _is_management_ssh_flow(row_src, row_dst, row_src_port, row_dst_port, target_ip=target_ip):
                    continue
                if (
                    (row_src == meta_src and row_dst == meta_dst)
                    or (row_src == meta_dst and row_dst == meta_src)
                ):
                    strict_rows.append(row)

        # Pass 2: if strict is empty, keep flows that involve either endpoint.
        endpoint_rows: list[dict[str, Any]] = []
        if not strict_rows:
            for row in buffered_rows:
                row_src = _clean_ip(row.get("src_ip"))
                row_dst = _clean_ip(row.get("dst_ip"))
                row_src_port = _clean_ip(row.get("src_port"))
                row_dst_port = _clean_ip(row.get("dst_port"))
                if _is_management_ssh_flow(row_src, row_dst, row_src_port, row_dst_port, target_ip=target_ip):
                    continue
                endpoints = {meta_dst}
                if meta_src:
                    endpoints.add(meta_src)
                if row_src in endpoints or row_dst in endpoints:
                    endpoint_rows.append(row)

        chosen_rows = strict_rows if strict_rows else endpoint_rows
        if not chosen_rows:
            chosen_rows = buffered_rows
        kept_rows = len(chosen_rows)
        applied = kept_rows > 0
        mode = "endpoint_pair" if strict_rows else ("endpoint_any" if endpoint_rows else "full_csv_fallback_zero_rows")

        attacker_src_hits = 0
        if expected_attackers:
            attacker_src_hits = sum(
                1 for row in chosen_rows if _clean_ip(row.get("src_ip")) in expected_attackers
            )
        external_src_hits_to_target = 0
        if target_ip:
            external_src_hits_to_target = sum(
                1
                for row in chosen_rows
                if _is_external_to_target_signal(
                    _clean_ip(row.get("src_ip")),
                    _clean_ip(row.get("dst_ip")),
                    target_ip=target_ip,
                )
            )

        if applied:
            with tmp_path.open("w", encoding="utf-8", newline="") as out_f:
                writer = csv.DictWriter(out_f, fieldnames=list(fieldnames))
                writer.writeheader()
                for row in chosen_rows:
                    writer.writerow(row)
            os.replace(str(tmp_path), str(csv_path))
        logger.info(
            "Endpoint filter for %s kept %d/%d rows (meta_src=%s, meta_dst=%s, mode=%s, applied=%s)",
            csv_path.name,
            kept_rows,
            total_rows,
            meta_src,
            meta_dst,
            mode,
            "yes" if applied else "no",
        )
        return {
            "total_rows": total_rows,
            "kept_rows": kept_rows,
            "applied": applied,
            "meta_src": meta_src,
            "meta_dst": meta_dst,
            "mode": mode,
            "attacker_sources": sorted(expected_attackers),
            "attacker_src_hits": attacker_src_hits,
            "external_src_hits_to_target": external_src_hits_to_target,
            "target_ip": target_ip,
            "inference_rows": len(chosen_rows),
        }
    except Exception as exc:
        logger.warning("Could not apply endpoint filter on %s: %s", csv_path, exc)
        return None
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except Exception:
                pass


def parse_result_json(raw_output: str) -> dict[str, Any]:
    text = (raw_output or "").strip()
    if not text:
        raise ValueError("Inference output is empty")

    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError(f"Could not locate JSON object in output: {text[:1000]}")
    payload = text[start:end + 1]
    return json.loads(payload)


def infer_decision_level(result: dict[str, Any]) -> str:
    binary_decision = str(result.get("binary_decision") or "").lower()
    conf = float(result.get("binary_attack_confidence") or 0.0)

    if binary_decision != "attack":
        return "low"
    if conf >= 0.90:
        return "high"
    if conf >= 0.60:
        return "medium"
    return "low"


def _threshold_decision_from_result(result: dict[str, Any], src_ip: str | None = None) -> dict[str, Any]:
    decision = apply_threshold_policy(result, src_ip=src_ip or "")
    if not decision.get("predicted_label"):
        decision["predicted_label"] = decision.get("pred_label")
    return decision


def run_shell(command: str) -> subprocess.CompletedProcess[str]:
    logger.info("RUN: %s", command)
    return subprocess.run(
        command,
        shell=True,
        text=True,
        capture_output=True,
        check=False,
    )


def run_curl_form(url: str, fields: dict[str, str]) -> dict[str, Any]:
    args = ["curl", "-sS", "-X", "POST", url]
    for key, value in fields.items():
        args.extend(["-F", f"{key}={value}"])

    logger.info("RUN CURL: %s", " ".join(shlex.quote(x) for x in args))
    result = subprocess.run(args, text=True, capture_output=True, check=False)

    if result.returncode != 0:
        raise RuntimeError(f"curl failed rc={result.returncode}: {result.stderr or result.stdout}")

    out = (result.stdout or "").strip()
    if not out:
        return {"status": "success"}

    try:
        return json.loads(out)
    except Exception:
        return {"status": "success", "raw": out}


def move_file_if_exists(src: Path, dst: Path) -> None:
    if src.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))


def delete_file_if_exists(path: Path) -> bool:
    if not path.exists():
        return False
    try:
        path.unlink()
        return True
    except Exception as exc:
        logger.warning("Could not delete file=%s: %s", path, exc)
        return False


def cleanup_success_artifacts(*, done_pcap: Path, done_meta: Path, csv_path: Path, run_id: str | None) -> None:
    deleted_paths: list[str] = []

    if DELETE_DONE_PCAP:
        if delete_file_if_exists(done_pcap):
            deleted_paths.append(str(done_pcap))
        if delete_file_if_exists(done_meta):
            deleted_paths.append(str(done_meta))

    if DELETE_FEATURE_CSV and delete_file_if_exists(csv_path):
        deleted_paths.append(str(csv_path))

    if deleted_paths:
        logger.info("Cleaned up %d artifacts for run_id=%s", len(deleted_paths), run_id)
        for p in deleted_paths:
            logger.info("Deleted artifact: %s", p)


def find_actual_csv(
    *,
    processing_pcap: Path,
    expected_csv_path: Path,
    before_csvs: set[str],
    extract_res: subprocess.CompletedProcess[str],
) -> Path:
    """
    Ưu tiên:
    1) đúng expected path
    2) file mới sinh ra có stem gần giống pcap
    3) file mới sinh ra mới nhất
    """
    if expected_csv_path.exists():
        return expected_csv_path

    after_csvs = list(FEATURES_DIR.glob("*.csv"))
    new_csvs = [p for p in after_csvs if p.name not in before_csvs]

    if new_csvs:
        stem_matches = [
            p for p in new_csvs
            if processing_pcap.stem in p.stem or p.stem in processing_pcap.stem
        ]
        if stem_matches:
            return max(stem_matches, key=lambda p: p.stat().st_mtime)
        return max(new_csvs, key=lambda p: p.stat().st_mtime)

    # fallback: thử tìm mọi file csv có stem gần đúng tên pcap
    all_matches = [
        p for p in FEATURES_DIR.glob("*.csv")
        if processing_pcap.stem in p.stem or p.stem in processing_pcap.stem
    ]
    if all_matches:
        return max(all_matches, key=lambda p: p.stat().st_mtime)

    raise RuntimeError(
        "extract finished but no CSV was created. "
        f"expected={expected_csv_path} "
        f"stdout={(extract_res.stdout or '')[:1000]} "
        f"stderr={(extract_res.stderr or '')[:1000]}"
    )


def table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone()
    return row is not None


def insert_inference_result(
    processing_pcap: Path,
    meta: dict[str, Any],
    result: dict[str, Any],
    *,
    resolved_label: str | None = None,
    resolved_src_ip: str | None = None,
    resolved_dst_ip: str | None = None,
    features_csv: Path | None = None,
) -> int | None:
    """
    Ghi thêm 1 dòng vào inference_results.
    Hàm này tự nhìn schema thật để chèn các cột đang có.
    """
    if not DB_PATH.exists():
        logger.warning("DB not found: %s", DB_PATH)
        return None

    conn = sqlite3.connect(str(DB_PATH))
    try:
        conn.row_factory = sqlite3.Row

        if not table_exists(conn, "inference_results"):
            logger.warning("Table inference_results does not exist")
            return None

        cols = conn.execute("PRAGMA table_info(inference_results)").fetchall()
        col_names = {row[1] for row in cols}

        candidate_values: dict[str, Any] = {
            "pcap_file": str(processing_pcap),
            "predicted_binary": result.get("binary_decision"),
            "predicted_label": resolved_label or resolve_attack_label(result.get("multiclass_label")) or (
                "benign" if str(result.get("binary_decision") or "").lower() != "attack" else None
            ),
            "binary_confidence": result.get("binary_attack_confidence"),
            "multiclass_confidence": result.get("multiclass_confidence"),
            "decision_level": result.get("decision_level"),
            "src_ip": resolved_src_ip or result.get("top_src_ip") or meta.get("src_ip"),
            "dst_ip": resolved_dst_ip or result.get("top_dst_ip") or meta.get("dst_ip"),
            "src_port": result.get("top_src_port"),
            "dst_port": result.get("top_dst_port"),
            "flow_count": result.get("n_windows"),
            "n_windows": result.get("n_windows"),
            "input_csv": str(features_csv) if features_csv else result.get("input_csv"),
            "features_csv": str(features_csv) if features_csv else result.get("input_csv"),
            "notes": json.dumps(result.get("notes", []), ensure_ascii=False),
        }

        insert_cols = [c for c in candidate_values.keys() if c in col_names]
        if not insert_cols:
            logger.warning("No compatible columns found for inference_results")
            return None

        placeholders = ", ".join(["?"] * len(insert_cols))
        sql = f"""
            INSERT INTO inference_results ({", ".join(insert_cols)})
            VALUES ({placeholders})
        """
        params = tuple(candidate_values[c] for c in insert_cols)

        cur = conn.execute(sql, params)
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def call_run_action(inference_id: int, src_ip: str | None, action_type: str, target_host: str = DEFAULT_TARGET_HOST) -> dict[str, Any]:
    return run_curl_form(
        f"{API_BASE}/api/run-action",
        {
            "inference_id": str(inference_id),
            "src_ip": str(src_ip or ""),
            "action_type": action_type,
            "target_host": target_host,
        },
    )


def resolve_decision_endpoints(meta: dict[str, Any], result: dict[str, Any]) -> tuple[str | None, str | None]:
    meta_src = _clean_ip(meta.get("src_ip"))
    meta_dst = _clean_ip(meta.get("dst_ip"))
    top_src = _clean_ip(result.get("top_src_ip"))
    top_dst = _clean_ip(result.get("top_dst_ip"))

    src_ip = meta_src or top_src or None
    dst_ip = meta_dst or top_dst or None
    return src_ip, dst_ip


def process_one_pcap(incoming_pcap: Path) -> None:
    run_id: str | None = None
    csv_path: Path | None = None
    meta_src = sidecar_meta_path(incoming_pcap)

    meta = load_meta_for_pcap(incoming_pcap)
    if not meta.get("pcap_file"):
        meta["pcap_file"] = incoming_pcap.name
    if not meta.get("run_id"):
        meta["run_id"] = incoming_pcap.stem

    processing_pcap = build_unique_processing_path(incoming_pcap)
    processing_meta = sidecar_meta_path(processing_pcap)
    expected_csv_path = FEATURES_DIR / f"{processing_pcap.stem}.csv"

    try:
        run_id = upsert_experiment_run(meta)
        patch_run(run_id, {"processing_stage": "uploaded", "progress_pct": 5, "run_status": "processing"})

        # Move pcap + meta sang processing
        move_file_if_exists(incoming_pcap, processing_pcap)
        move_file_if_exists(meta_src, processing_meta)

        # STEP 1: FEATURE EXTRACTION
        patch_run(run_id, {"processing_stage": "extracting", "progress_pct": 15})
        if INLINE_EXTRACT:
            use_split = should_use_split_extract(processing_pcap)
            size_now_mb = round(file_size_mb(processing_pcap), 3)
            logger.info(
                "Inline extract for %s (size_mb=%.3f, use_split=%s, split_threshold_mb=%.3f, split_chunk_mb=%d, workers=%d)",
                processing_pcap.name,
                size_now_mb,
                use_split,
                EXTRACT_SPLIT_THRESHOLD_MB,
                EXTRACT_SPLIT_CHUNK_MB,
                EXTRACT_PARALLEL_WORKERS,
            )
            out_csv = convert_pcap_to_csv(
                str(processing_pcap),
                str(expected_csv_path),
                use_split=use_split,
                split_chunk_mb=EXTRACT_SPLIT_CHUNK_MB,
                parallel_workers=EXTRACT_PARALLEL_WORKERS,
            )
            csv_path = Path(out_csv).resolve()
            if not csv_path.exists():
                raise RuntimeError(f"extract completed but CSV not found: {csv_path}")
        else:
            before_csvs = {p.name for p in FEATURES_DIR.glob("*.csv")}
            extract_cmd = EXTRACT_CMD_TEMPLATE.format(
                pcap=quote_path(processing_pcap),
                csv=quote_path(expected_csv_path),
            )
            extract_res = run_shell(extract_cmd)
            if extract_res.returncode != 0:
                if extract_res.returncode == 124:
                    raise RuntimeError(
                        f"feature extraction timeout after {EXTRACT_TIMEOUT_SEC}s: "
                        f"{processing_pcap.name}"
                    )
                raise RuntimeError(
                    f"extract failed rc={extract_res.returncode}: "
                    f"{(extract_res.stderr or extract_res.stdout or '').strip()[:4000]}"
                )

            csv_path = find_actual_csv(
                processing_pcap=processing_pcap,
                expected_csv_path=expected_csv_path,
                before_csvs=before_csvs,
                extract_res=extract_res,
            )
        logger.info("Using extracted CSV: %s", csv_path)
        filter_stats = filter_features_csv_for_meta_endpoints(csv_path, meta)
        filter_reason = ""
        no_signal_guard = False
        no_signal_result: dict[str, Any] | None = None
        if filter_stats:
            total_rows = int(filter_stats.get("total_rows") or 0)
            kept_rows = int(filter_stats.get("kept_rows") or 0)
            applied = bool(filter_stats.get("applied"))
            filter_mode = str(filter_stats.get("mode") or "")
            if filter_mode:
                filter_reason = f"endpoint_filter_mode={filter_mode}"
            if total_rows > 0 and kept_rows == 0 and not applied:
                logger.info(
                    "No rows matched endpoint pair for %s. Falling back to full CSV inference.",
                    csv_path.name,
                )
                suffix = "endpoint_filter_zero_rows_fallback_to_full_csv"
                filter_reason = f"{filter_reason};{suffix}" if filter_reason else suffix
            if (
                LIVE_REQUIRE_ATTACKER_SIGNAL
                and _is_live_capture(meta)
                and int(filter_stats.get("inference_rows") or 0) > 0
            ):
                attacker_sources = set(filter_stats.get("attacker_sources") or [])
                attacker_src_hits = int(filter_stats.get("attacker_src_hits") or 0)
                external_src_hits_to_target = int(filter_stats.get("external_src_hits_to_target") or 0)
                inference_rows = int(filter_stats.get("inference_rows") or 0)
                guard_triggered = False
                guard_reason = ""
                if external_src_hits_to_target < LIVE_MIN_EXTERNAL_SRC_TO_TARGET_ROWS:
                    guard_triggered = True
                    guard_reason = f"no_signal_external_to_target_hits={external_src_hits_to_target}"
                elif (
                    LIVE_ENFORCE_ATTACKER_SOURCE_LIST
                    and attacker_sources
                    and attacker_src_hits < LIVE_MIN_ATTACKER_SRC_ROWS
                ):
                    guard_triggered = True
                    guard_reason = f"no_signal_attacker_src_hits={attacker_src_hits}"

                if guard_triggered:
                    no_signal_guard = True
                    no_signal_result = _build_no_signal_result(
                        csv_path,
                        expected_attacker_sources=attacker_sources,
                        attacker_src_hits=attacker_src_hits,
                        external_src_hits_to_target=external_src_hits_to_target,
                        n_windows=inference_rows,
                    )
                    suffix = guard_reason
                    filter_reason = f"{filter_reason};{suffix}" if filter_reason else suffix
                    logger.info(
                        "No-signal guard triggered for %s (attackers=%s, src_hits=%d, ext_hits=%d, min_ext=%d, min_src=%d).",
                        csv_path.name,
                        ",".join(sorted(attacker_sources)),
                        attacker_src_hits,
                        external_src_hits_to_target,
                        LIVE_MIN_EXTERNAL_SRC_TO_TARGET_ROWS,
                        LIVE_MIN_ATTACKER_SRC_ROWS,
                    )

        mark_feature_done(run_id)
        patch_run(run_id, {"processing_stage": "processing", "progress_pct": 45})

        # STEP 2: INFERENCE
        if no_signal_guard and no_signal_result is not None:
            result = no_signal_result
        elif INLINE_INFERENCE:
            result = run_inference(
                input_csv=str(csv_path),
                binary_model_path=str(BINARY_MODEL_PATH),
                binary_scaler_path=str(BINARY_SCALER_PATH) if BINARY_SCALER_PATH.exists() else None,
                feature_cols_path=str(BINARY_FEATURE_COLS_PATH),
                multiclass_model_path=str(MULTICLASS_MODEL_PATH) if MULTICLASS_MODEL_PATH.exists() else None,
                multiclass_scaler_path=str(MULTICLASS_SCALER_PATH) if MULTICLASS_SCALER_PATH.exists() else None,
                multiclass_feature_cols_path=str(MULTICLASS_FEATURE_COLS_PATH) if MULTICLASS_FEATURE_COLS_PATH.exists() else None,
                label_encoder_path=str(MULTICLASS_LABEL_ENCODER_PATH) if MULTICLASS_LABEL_ENCODER_PATH.exists() else None,
                label_map_path=str(LABEL_MAP_PATH) if LABEL_MAP_PATH.exists() else None,
                multiclass_thresholds_path=str(MULTICLASS_THRESHOLDS_PATH) if MULTICLASS_THRESHOLDS_PATH.exists() else None,
                multiclass_max_windows=MULTICLASS_MAX_WINDOWS,
            )
        else:
            infer_cmd = INFER_CMD_TEMPLATE.format(csv=quote_path(csv_path))
            infer_res = run_shell(infer_cmd)
            if infer_res.returncode != 0:
                raise RuntimeError(
                    f"inference failed rc={infer_res.returncode}: "
                    f"{(infer_res.stderr or infer_res.stdout or '').strip()[:4000]}"
                )

            result = parse_result_json(infer_res.stdout)
        if not result.get("decision_level"):
            result["decision_level"] = infer_decision_level(result)

        mark_inference_done(run_id, result)
        src_ip, dst_ip = resolve_decision_endpoints(meta, result)
        decision = _threshold_decision_from_result(result, src_ip=src_ip)
        policy_reason = str(decision.get("policy_reason") or "")
        if filter_reason:
            policy_reason = f"{policy_reason};{filter_reason}" if policy_reason else filter_reason
        patch_run(
            run_id,
            {
                "threshold_level": decision["threshold_level"],
                "decision": decision["decision"],
                "playbook_id": decision["playbook_id"],
                "action_result": decision["action_result"],
                "predicted_label": decision["predicted_label"],
                "policy_reason": policy_reason,
                "processing_stage": "inferred",
                "progress_pct": 75,
            },
        )
        logger.info(
            "Threshold decision for run_id=%s: level=%s decision=%s reason=%s",
            run_id,
            decision.get("threshold_level"),
            decision.get("decision"),
            policy_reason or "-",
        )

        # STEP 3: GHI inference_results
        inference_id = insert_inference_result(
            processing_pcap,
            meta,
            result,
            resolved_label=decision.get("predicted_label"),
            resolved_src_ip=src_ip,
            resolved_dst_ip=dst_ip,
            features_csv=csv_path,
        )
        logger.info("Inserted inference_results id=%s for run_id=%s", inference_id, run_id)

        # STEP 4: AUTO ACTIONS
        if AUTO_ACTIONS and inference_id:
            actions = recommended_actions_for_threshold(
                threshold_level=decision.get("threshold_level"),
                decision=decision.get("decision"),
                whitelist_rule=decision.get("whitelist_rule"),
            )
            logger.info(
                "Selected actions for run_id=%s by threshold_level=%s decision=%s: %s",
                run_id,
                decision.get("threshold_level"),
                decision.get("decision"),
                actions,
            )
            last_action_status = "none"

            for action in actions:
                try:
                    action_result = call_run_action(
                        inference_id=inference_id,
                        src_ip=src_ip,
                        action_type=action,
                        target_host=DEFAULT_TARGET_HOST,
                    )

                    status = str(action_result.get("status") or "success").lower()
                    ok = "success" if status in ("ok", "success") else "failed"

                    if action == "review":
                        mark_review_done(run_id, ok)
                    elif action == "respond":
                        mark_respond_done(run_id, ok)
                    last_action_status = ok

                    logger.info("Action %s completed with status=%s for run_id=%s", action, ok, run_id)
                except Exception as action_exc:
                    logger.exception("Action %s failed for run_id=%s: %s", action, run_id, action_exc)
                    if action == "review":
                        mark_review_done(run_id, "failed")
                    elif action == "respond":
                        mark_respond_done(run_id, "failed")
                    last_action_status = "failed"

            patch_run(run_id, {"action_result": last_action_status, "progress_pct": 95})

        # Move pcap + meta sang done
        done_pcap = DONE_DIR / processing_pcap.name
        done_meta = DONE_DIR / processing_meta.name
        move_file_if_exists(processing_pcap, done_pcap)
        move_file_if_exists(processing_meta, done_meta)
        if csv_path is not None:
            cleanup_success_artifacts(
                done_pcap=done_pcap,
                done_meta=done_meta,
                csv_path=csv_path,
                run_id=run_id,
            )
        patch_run(run_id, {"processing_stage": "done", "progress_pct": 100, "run_status": "completed"})

        logger.info("PCAP done: %s", processing_pcap.name)

    except Exception as exc:
        logger.exception("Failed processing pcap=%s: %s", incoming_pcap.name, exc)
        traceback.print_exc()

        if run_id:
            try:
                mark_run_failed(run_id, str(exc))
                patch_run(run_id, {"processing_stage": "failed", "progress_pct": 100})
            except Exception:
                logger.exception("Could not mark run failed for %s", run_id)

        # Move pcap + meta sang failed
        try:
            if processing_pcap.exists():
                move_file_if_exists(processing_pcap, FAILED_DIR / processing_pcap.name)
            elif incoming_pcap.exists():
                move_file_if_exists(incoming_pcap, FAILED_DIR / incoming_pcap.name)

            if processing_meta.exists():
                move_file_if_exists(processing_meta, FAILED_DIR / processing_meta.name)
            elif meta_src.exists():
                move_file_if_exists(meta_src, FAILED_DIR / meta_src.name)
        except Exception:
            logger.exception("Could not move failed files to failed dir")


def main() -> None:
    ensure_dirs()
    logger.info("PCAP worker started. incoming=%s", INCOMING_DIR)

    while True:
        try:
            pcaps = sorted(INCOMING_DIR.glob("*.pcap"))
            if not pcaps:
                time.sleep(POLL_INTERVAL_SEC)
                continue

            for incoming_pcap in pcaps:
                process_one_pcap(incoming_pcap)

        except KeyboardInterrupt:
            logger.info("PCAP worker stopped by keyboard interrupt")
            break
        except Exception as exc:
            logger.exception("Worker main loop error: %s", exc)
            time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    main()
