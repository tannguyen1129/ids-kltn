from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

BASE_DIR = Path(os.getenv("IDS_BASE_DIR", str(ROOT_DIR)))

from ids_lab.detection.threshold_policy import apply_threshold_policy


def run_playbook(
    *,
    inventory: Path,
    playbook_path: Path,
    target_host: str,
    src_ip: str,
    run_id: str,
    pred_label: str,
    threshold_level: str,
) -> dict[str, Any]:
    extra_vars = {
        "target_host": target_host,
        "src_ip": src_ip,
        "run_id": run_id,
        "predicted_label": pred_label,
        "decision_level": threshold_level,
    }

    cmd = [
        "ansible-playbook",
        "-i",
        str(inventory),
        str(playbook_path),
        "-e",
        json.dumps(extra_vars, ensure_ascii=False),
    ]
    proc = subprocess.run(cmd, text=True, capture_output=True, check=False)
    return {
        "command": " ".join(cmd),
        "return_code": int(proc.returncode),
        "status": "success" if proc.returncode == 0 else "failed",
        "stdout_tail": (proc.stdout or "")[-4000:],
        "stderr_tail": (proc.stderr or "")[-4000:],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply threshold policy and optionally execute Ansible playbook")
    parser.add_argument("--prediction-json", required=True)
    parser.add_argument("--output-json", required=True)
    parser.add_argument("--target", default="target-01")
    parser.add_argument("--src-ip", default="")
    parser.add_argument("--run-id", default="")
    parser.add_argument("--execute-action", action="store_true")
    parser.add_argument("--inventory", default=str(BASE_DIR / "ansible" / "inventory.ini"))
    parser.add_argument("--playbooks-dir", default=str(BASE_DIR / "ansible" / "playbooks"))
    args = parser.parse_args()

    prediction = json.loads(Path(args.prediction_json).read_text(encoding="utf-8"))
    decision = apply_threshold_policy(prediction, src_ip=args.src_ip)

    action = {
        "action_result": decision.get("action_result") or ("whitelist" if decision.get("decision") == "whitelist_no_action" else "none"),
        "stdout_tail": "",
        "stderr_tail": "",
        "command": "",
    }

    if args.execute_action and decision.get("playbook_id") != "none":
        playbook_path = Path(args.playbooks_dir) / str(decision.get("playbook_id"))
        if not playbook_path.exists():
            action = {
                "action_result": "failed",
                "stdout_tail": "",
                "stderr_tail": f"Playbook not found: {playbook_path}",
                "command": "",
            }
        else:
            playbook_result = run_playbook(
                inventory=Path(args.inventory),
                playbook_path=playbook_path,
                target_host=args.target,
                src_ip=args.src_ip,
                run_id=args.run_id,
                pred_label=str(decision.get("pred_label") or "unknown"),
                threshold_level=str(decision.get("threshold_level") or "T1"),
            )
            action = {
                "action_result": playbook_result["status"],
                "stdout_tail": playbook_result["stdout_tail"],
                "stderr_tail": playbook_result["stderr_tail"],
                "command": playbook_result["command"],
            }

    merged = {
        **decision,
        **action,
    }

    output_path = Path(args.output_json).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(merged, ensure_ascii=False))


if __name__ == "__main__":
    main()
