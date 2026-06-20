from __future__ import annotations

import shutil
from datetime import datetime
from pathlib import Path
import uuid

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles

from ids_lab.core.config import INCOMING_DIR, ensure_dirs

WEB_DIR = Path(__file__).resolve().parents[1] / "web"
TEMPLATES_DIR = WEB_DIR / "templates"
STATIC_DIR = WEB_DIR / "static"
from ids_lab.db.database import (
    fetch_one,
    get_latest_actions,
    get_latest_inferences,
    get_latest_raw_events,
    get_latest_thresholds,
    get_summary,
    init_db,
    insert_raw_event,
    list_whitelist_rules,
    match_whitelist,
    upsert_whitelist_rule,
    set_whitelist_rule_enabled,
    delete_whitelist_rule,
)
from ids_lab.response.playbook import execute_action
from ids_lab.db.experiment_store import db_fetchone as exp_db_fetchone, mark_review_done, mark_respond_done, patch_run

app = FastAPI(title="IDS Lab Console", version="2.0.0")

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# =========================================================
# INCLUDE NEW EXPERIMENTS API
# =========================================================
try:
    from ids_lab.api.routes_experiments import router as experiments_router
    app.include_router(experiments_router)
except Exception as exc:
    # Không làm app chết chỉ vì router experiments lỗi import
    print(f"[WARN] Could not include experiments_router: {exc}")


# =========================================================
# STARTUP
# =========================================================
@app.on_event("startup")
def startup():
    ensure_dirs()
    init_db()


# =========================================================
# BASIC ROUTES
# =========================================================
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
def index():
    page = TEMPLATES_DIR / "index.html"
    if not page.exists():
        raise HTTPException(status_code=404, detail=f"dashboard template missing: {page}")
    return HTMLResponse(page.read_text(encoding="utf-8"))


# =========================================================
# OLD DASHBOARD APIs - GIỮ NGUYÊN
# =========================================================
@app.get("/api/dashboard")
def dashboard():
    return {
        "summary": get_summary(),
        "raw_events": get_latest_raw_events(20),
        "thresholds": get_latest_thresholds(20),
        "inferences": get_latest_inferences(20),
        "actions": get_latest_actions(20),
    }


@app.get("/api/raw-events")
def raw_events(limit: int = 20):
    return get_latest_raw_events(limit)


@app.get("/api/thresholds")
def thresholds(limit: int = 20):
    return get_latest_thresholds(limit)


@app.get("/api/inferences")
def inferences(limit: int = 20):
    return get_latest_inferences(limit)


@app.get("/api/actions")
def actions(limit: int = 20):
    return get_latest_actions(limit)


@app.get("/api/whitelist")
def whitelist_rules(include_disabled: bool = False):
    return {"items": list_whitelist_rules(include_disabled=include_disabled)}


@app.post("/api/whitelist")
def add_whitelist_rule(
    value: str = Form(...),
    reason: str = Form("trusted lab source"),
    owner: str = Form("lab-admin"),
    enabled: bool = Form(True),
    expires_at: str = Form(""),
):
    try:
        rule_id = upsert_whitelist_rule(
            value=value,
            reason=reason,
            owner=owner,
            enabled=enabled,
            expires_at=expires_at or None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"ok": True, "id": rule_id, "items": list_whitelist_rules(include_disabled=True)}


@app.post("/api/whitelist/{rule_id}/enable")
def enable_whitelist_rule(rule_id: int):
    set_whitelist_rule_enabled(rule_id, True)
    return {"ok": True, "items": list_whitelist_rules(include_disabled=True)}


@app.post("/api/whitelist/{rule_id}/disable")
def disable_whitelist_rule(rule_id: int):
    set_whitelist_rule_enabled(rule_id, False)
    return {"ok": True, "items": list_whitelist_rules(include_disabled=True)}


@app.delete("/api/whitelist/{rule_id}")
def remove_whitelist_rule(rule_id: int):
    delete_whitelist_rule(rule_id)
    return {"ok": True, "items": list_whitelist_rules(include_disabled=True)}


@app.get("/api/whitelist/check")
def check_whitelist(src_ip: str):
    rule = match_whitelist(src_ip)
    return {"src_ip": src_ip, "whitelisted": rule is not None, "rule": rule}


# =========================================================
# UPLOAD PCAP - GIỮ NGUYÊN
# =========================================================
@app.post("/api/upload-pcap")
async def upload_pcap(file: UploadFile = File(...)):
    if not file.filename or not file.filename.endswith(".pcap"):
        raise HTTPException(status_code=400, detail="Only .pcap files are accepted.")

    original_name = Path(file.filename).name
    safe_stem = Path(original_name).stem.replace(" ", "_")
    suffix = Path(original_name).suffix
    job_id = datetime.utcnow().strftime("%Y%m%d%H%M%S") + "_" + uuid.uuid4().hex[:8]
    saved_name = f"{safe_stem}__{job_id}{suffix}"

    target_path = INCOMING_DIR / saved_name
    with target_path.open("wb") as f:
        shutil.copyfileobj(file.file, f)

    raw_id = insert_raw_event(
        source_type="upload",
        source_host="dashboard",
        event_type="pcap_upload",
        message=f"PCAP uploaded: {original_name} -> {saved_name}",
        pcap_file=str(target_path),
        metadata={
            "original_name": original_name,
            "saved_name": saved_name,
        },
    )

    return {
        "ok": True,
        "raw_event_id": raw_id,
        "original_name": original_name,
        "saved_name": saved_name,
        "saved_to": str(target_path),
    }


def _find_run_id_for_inference(inference: dict) -> str | None:
    pcap_name = Path(str(inference.get("pcap_file") or "")).name
    if not pcap_name:
        return None

    row = exp_db_fetchone(
        "SELECT run_id FROM experiment_runs WHERE pcap_file = ? ORDER BY id DESC LIMIT 1",
        (pcap_name,),
    )
    if row:
        return str(row["run_id"])

    stem = Path(pcap_name).stem
    row = exp_db_fetchone(
        "SELECT run_id FROM experiment_runs WHERE run_id = ? ORDER BY id DESC LIMIT 1",
        (stem,),
    )
    if row:
        return str(row["run_id"])
    return None


def _sync_run_action_status(*, inference: dict, action_type: str, action_status: str) -> str | None:
    run_id = _find_run_id_for_inference(inference)
    if not run_id:
        return None

    status_low = str(action_status or "").lower()
    ok = "success" if status_low in {"ok", "success", "skipped"} else "failed"

    if action_type == "review":
        mark_review_done(run_id, ok)
    elif action_type == "respond":
        mark_respond_done(run_id, ok)

    patch_run(run_id, {"action_result": ok})
    return run_id


# =========================================================
# RUN ACTION - GIỮ NGUYÊN
# =========================================================
@app.post("/api/run-action")
def run_action(
    inference_id: int = Form(...),
    src_ip: str = Form(...),
    action_type: str = Form(...),
    target_host: str = Form("target-01"),
):
    if action_type not in {"review", "respond"}:
        raise HTTPException(status_code=400, detail="action_type must be review or respond")

    inference = fetch_one("SELECT * FROM inference_results WHERE id = ?", (inference_id,))
    if not inference:
        raise HTTPException(status_code=404, detail=f"inference_id={inference_id} not found")

    result = execute_action(
        inference_id=inference_id,
        action_type=action_type,
        src_ip=src_ip,
        predicted_label=inference.get("predicted_label"),
        decision_level=inference.get("decision_level"),
        target_host=target_host,
    )

    run_id = _sync_run_action_status(
        inference=inference,
        action_type=action_type,
        action_status=str(result.get("status") or ""),
    )
    if run_id:
        result["run_id"] = run_id

    return result


# =========================================================
# SECONDARY DASHBOARD PAGES (served from web/templates + web/static)
# =========================================================
@app.get("/dashboard/experiments")
def dashboard_experiments():
    page = TEMPLATES_DIR / "dashboard_experiments.html"
    if not page.exists():
        raise HTTPException(status_code=404, detail=f"missing: {page}")
    return FileResponse(str(page), media_type="text/html")


@app.get("/dashboard/pcap")
def dashboard_pcap():
    page = TEMPLATES_DIR / "dashboard_pcap.html"
    if not page.exists():
        raise HTTPException(status_code=404, detail=f"missing: {page}")
    return FileResponse(str(page), media_type="text/html")


# Backward-compatible JS paths (old dashboards referenced these URLs directly).
@app.get("/dashboard_experiments.js")
@app.get("/dashboard/dashboard_experiments.js")
def _exp_js():
    return FileResponse(str(STATIC_DIR / "dashboard_experiments.js"), media_type="application/javascript")


@app.get("/dashboard_pcap.js")
@app.get("/dashboard/dashboard_pcap.js")
def _pcap_js():
    return FileResponse(str(STATIC_DIR / "dashboard_pcap.js"), media_type="application/javascript")


def run() -> None:
    """Console entry point: launch the API with uvicorn."""
    import os
    import uvicorn
    uvicorn.run(
        "ids_lab.api.app:app",
        host=os.getenv("IDS_API_HOST", "0.0.0.0"),
        port=int(os.getenv("IDS_API_PORT", "8080")),
    )


if __name__ == "__main__":
    run()
