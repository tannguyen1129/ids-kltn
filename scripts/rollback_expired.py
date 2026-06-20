from __future__ import annotations

"""Reaper that releases auto-applied mitigations whose TTL has elapsed.

Run periodically (cron or a systemd timer). For each expired block it executes
the recorded release playbook on the target and marks the row released so it is
not retried. See docs/mo_ta_lab.md §5.4 (rollback / cooldown safety).
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ids_lab.core.config import ANSIBLE_DIR, ANSIBLE_INVENTORY, DEFAULT_TARGET_HOST, RELEASE_PLAYBOOK
from ids_lab.db.database import init_db, list_expired_mitigations, mark_mitigation_released


def _run_release(mitigation: dict, *, dry_run: bool) -> tuple[str, str]:
    src_ip = str(mitigation.get("src_ip") or "")
    target_host = str(mitigation.get("target_host") or DEFAULT_TARGET_HOST)
    release_rel = str(mitigation.get("release_playbook") or RELEASE_PLAYBOOK)
    playbook_path = Path(ANSIBLE_DIR) / release_rel

    if not src_ip:
        return "failed", "missing src_ip"
    if not playbook_path.exists():
        return "failed", f"release playbook not found: {playbook_path}"

    extra_vars = {
        "target_host": target_host,
        "src_ip": src_ip,
        "inference_id": mitigation.get("inference_id"),
        "decision_level": mitigation.get("decision_level") or "unknown",
        "predicted_label": mitigation.get("predicted_label") or "unknown",
    }
    cmd = [
        "ansible-playbook",
        "-i",
        str(ANSIBLE_INVENTORY),
        str(playbook_path),
        "-e",
        json.dumps(extra_vars, ensure_ascii=False),
    ]
    if dry_run:
        return "skipped", f"dry-run: {' '.join(cmd)}"

    proc = subprocess.run(cmd, cwd=str(ANSIBLE_DIR), capture_output=True, text=True, timeout=180)
    status = "released" if proc.returncode == 0 else "failed"
    detail = (proc.stdout or proc.stderr or "")[-2000:]
    return status, detail


def main() -> None:
    parser = argparse.ArgumentParser(description="Release expired mitigations (rollback TTL reaper)")
    parser.add_argument("--dry-run", action="store_true", help="List/plan releases without executing playbooks")
    args = parser.parse_args()

    init_db()
    expired = list_expired_mitigations()
    if not expired:
        print(json.dumps({"ok": True, "expired": 0, "released": 0}, ensure_ascii=False))
        return

    released = 0
    failed = 0
    results = []
    for m in expired:
        status, detail = _run_release(m, dry_run=args.dry_run)
        if not args.dry_run:
            mark_mitigation_released(int(m["id"]), status, detail)
        if status == "released":
            released += 1
        elif status == "failed":
            failed += 1
        results.append({"id": m.get("id"), "src_ip": m.get("src_ip"), "status": status})

    print(
        json.dumps(
            {
                "ok": failed == 0,
                "expired": len(expired),
                "released": released,
                "failed": failed,
                "dry_run": args.dry_run,
                "results": results,
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
