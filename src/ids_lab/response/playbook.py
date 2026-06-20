from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from ids_lab.core.config import (
    ACTION_COOLDOWN_SECONDS,
    ANSIBLE_DIR,
    ANSIBLE_INVENTORY,
    DEFAULT_TARGET_HOST,
    MITIGATION_TTL_SECONDS,
    PLAYBOOK_MAP_PATH,
    RELEASE_PLAYBOOK,
)
from ids_lab.db.database import (
    insert_action,
    match_whitelist,
    recent_successful_action,
    register_mitigation,
)
from ids_lab.detection.threshold_policy import normalize_attack_label

# Respond playbooks that apply a firewall block / service isolation and therefore
# must be tracked so the reaper can roll them back after the TTL. Non-blocking
# respond playbooks (alerts, releases, evidence) are intentionally excluded.
BLOCKING_RESPOND_PLAYBOOKS = {
    "block_ip.yml",
    "block_src_ufw.yml",
    "isolate_service.yml",
    "contain_web_attack.yml",
    "mitigate_dns_tunnel.yml",
    "mitigate_malware_c2.yml",
    "mitigate_lateral_movement.yml",
    "mitigate_arp_spoofing.yml",
}


def _normalize_label(value: str | None) -> str:
    return str(value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _is_blocking_playbook(playbook_rel: str) -> bool:
    return Path(playbook_rel).name in BLOCKING_RESPOND_PLAYBOOKS


def load_playbook_map() -> dict[str, Any]:
    if Path(PLAYBOOK_MAP_PATH).exists():
        with open(PLAYBOOK_MAP_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {
        "default": {
            "review": "playbooks/collect_evidence.yml",
            "respond": "playbooks/block_src_ufw.yml",
        }
    }


def resolve_playbook(action_type: str, predicted_label: str | None = None) -> str:
    mapping = load_playbook_map()
    normalized_mapping: dict[str, Any] = {}
    for label, conf in mapping.items():
        if label == "default":
            continue
        normalized_mapping[_normalize_label(label)] = conf

    # Collapse fine-grained CICIoT labels (e.g. "DDoS-HTTP_Flood") to the same
    # coarse groups the threshold policy uses ("ddos"), so the map lookup hits
    # the intended playbook instead of falling through to "default".
    normalized_label = normalize_attack_label(predicted_label) or _normalize_label(predicted_label)
    label_aliases = {
        "unknown_suspect": "needs_review",
        "unknown_attack": "needs_review",
        "unknown": "needs_review",
    }
    normalized_label = label_aliases.get(normalized_label, normalized_label)

    if normalized_label and normalized_label in normalized_mapping and action_type in normalized_mapping[normalized_label]:
        return normalized_mapping[normalized_label][action_type]
    # Fall back to the raw normalized label if the coarse group is not mapped.
    raw_norm = _normalize_label(predicted_label)
    if raw_norm and raw_norm in normalized_mapping and action_type in normalized_mapping[raw_norm]:
        return normalized_mapping[raw_norm][action_type]
    if "default" in mapping and action_type in mapping["default"]:
        return mapping["default"][action_type]
    raise ValueError(f"No playbook mapping found for action_type={action_type} label={predicted_label}")


def execute_action(
    *,
    inference_id: int,
    action_type: str,
    src_ip: str,
    predicted_label: str | None,
    decision_level: str | None,
    target_host: str | None = None,
) -> dict[str, Any]:
    whitelist_rule = match_whitelist(src_ip)
    if whitelist_rule:
        result = {
            "inference_id": inference_id,
            "action_type": action_type,
            "src_ip": src_ip,
            "target_host": target_host or DEFAULT_TARGET_HOST,
            "playbook_name": "whitelist_skip",
            "status": "skipped",
            "command": "",
            "stdout": f"Skipped {action_type}: source IP matched whitelist rule {whitelist_rule.get('value')}",
            "stderr": "",
            "return_code": 0,
            "metadata": {
                "predicted_label": predicted_label,
                "decision_level": decision_level,
                "whitelist_rule": whitelist_rule,
            },
        }
        action_id = insert_action(result)
        result["id"] = action_id
        return result

    target_host = target_host or DEFAULT_TARGET_HOST

    # Cooldown: avoid repeating the same respond action on a source IP within a
    # short window (mo_ta_lab §5.4). Review actions are not rate-limited.
    if action_type == "respond" and src_ip:
        recent = recent_successful_action(
            src_ip, "respond", ACTION_COOLDOWN_SECONDS, target_host=target_host
        )
        if recent:
            result = {
                "inference_id": inference_id,
                "action_type": action_type,
                "src_ip": src_ip,
                "target_host": target_host,
                "playbook_name": "cooldown_skip",
                "status": "skipped",
                "command": "",
                "stdout": (
                    f"Skipped respond: cooldown active for {src_ip} "
                    f"(last respond at {recent.get('created_at')}, window={ACTION_COOLDOWN_SECONDS}s)"
                ),
                "stderr": "",
                "return_code": 0,
                "metadata": {
                    "predicted_label": predicted_label,
                    "decision_level": decision_level,
                    "cooldown_seconds": ACTION_COOLDOWN_SECONDS,
                    "cooldown_reference_action_id": recent.get("id"),
                },
            }
            action_id = insert_action(result)
            result["id"] = action_id
            return result

    playbook_rel = resolve_playbook(action_type=action_type, predicted_label=predicted_label)
    playbook_path = Path(ANSIBLE_DIR) / playbook_rel
    inventory_path = Path(ANSIBLE_INVENTORY)

    extra_vars = {
        "target_host": target_host,
        "src_ip": src_ip,
        "inference_id": inference_id,
        "decision_level": decision_level or "unknown",
        "predicted_label": predicted_label or "unknown",
    }

    cmd = [
        "ansible-playbook",
        "-i",
        str(inventory_path),
        str(playbook_path),
        "-e",
        json.dumps(extra_vars, ensure_ascii=False),
    ]

    proc = subprocess.run(
        cmd,
        cwd=str(ANSIBLE_DIR),
        capture_output=True,
        text=True,
        timeout=180,
    )

    result = {
        "inference_id": inference_id,
        "action_type": action_type,
        "src_ip": src_ip,
        "target_host": target_host,
        "playbook_name": playbook_rel,
        "status": "success" if proc.returncode == 0 else "failed",
        "command": " ".join(cmd),
        "stdout": proc.stdout[-15000:],
        "stderr": proc.stderr[-15000:],
        "return_code": int(proc.returncode),
        "metadata": {"predicted_label": predicted_label, "decision_level": decision_level},
    }
    action_id = insert_action(result)
    result["id"] = action_id

    # Track successful blocking responses so the reaper can auto-release them.
    if (
        action_type == "respond"
        and proc.returncode == 0
        and src_ip
        and _is_blocking_playbook(playbook_rel)
        and MITIGATION_TTL_SECONDS > 0
    ):
        try:
            mitigation_id = register_mitigation(
                src_ip=src_ip,
                target_host=target_host,
                playbook_name=playbook_rel,
                release_playbook=RELEASE_PLAYBOOK,
                ttl_seconds=MITIGATION_TTL_SECONDS,
                inference_id=inference_id,
                action_id=action_id,
                predicted_label=predicted_label,
                decision_level=decision_level,
            )
            result["mitigation_id"] = mitigation_id
            result["mitigation_ttl_seconds"] = MITIGATION_TTL_SECONDS
        except Exception as exc:  # pragma: no cover - rollback tracking is best-effort
            result.setdefault("metadata", {})["mitigation_register_error"] = (
                f"{type(exc).__name__}: {exc}"
            )

    return result
