from __future__ import annotations

from typing import Any, Callable

from app.db import match_whitelist

ATTACK_TYPES: dict[int, str] = {
    0: "Backdoor_Malware",
    1: "BrowserHijacking",
    2: "CommandInjection",
    3: "DDoS-ACK_Fragmentation",
    4: "DDoS-HTTP_Flood",
    5: "DDoS-ICMP_Flood",
    6: "DDoS-ICMP_Fragmentation",
    7: "DDoS-PSHACK_Flood",
    8: "DDoS-RSTFINFlood",
    9: "DDoS-SYN_Flood",
    10: "DDoS-SlowLoris",
    11: "DDoS-SynonymousIP_Flood",
    12: "DDoS-TCP_Flood",
    13: "DDoS-UDP_Flood",
    14: "DDoS-UDP_Fragmentation",
    15: "DictionaryBruteForce",
    16: "DoS-HTTP_Flood",
    17: "DoS-SYN_Flood",
    18: "DoS-TCP_Flood",
    19: "DoS-UDP_Flood",
    20: "MITM-ArpSpoofing",
    21: "Mirai-greeth_flood",
    22: "Mirai-greip_flood",
    23: "Mirai-udpplain",
    24: "Recon-HostDiscovery",
    25: "Recon-OSScan",
    26: "Recon-PingSweep",
    27: "Recon-PortScan",
    28: "SqlInjection",
    29: "Uploading_Attack",
    30: "VulnerabilityScan",
    31: "XSS",
}

T2_BLOCK_IP_LABELS = {"recon", "brute_force"}
T2_WEB_CONTAIN_LABELS = {"web_probe", "xss", "sql_injection", "web_attack"}
T2_DNS_LABELS = {"dns_tunnel", "dns_exfiltration"}
T3_MALWARE_LABELS = {"malware_c2", "botnet", "ransomware"}
T3_LATERAL_LABELS = {"lateral_movement", "smb_bruteforce", "pass_the_hash"}
T3_DOS_LABELS = {"dos", "ddos"}

WHITELIST_BYPASS_LABELS = (
    T3_DOS_LABELS
    | T3_MALWARE_LABELS
    | T3_LATERAL_LABELS
    | {"dns_exfiltration"}
)
WHITELIST_BYPASS_CONFIDENCE = 0.95


def _extract_class_index(raw: str | None) -> int | None:
    text = str(raw or "").strip().lower()
    if not text:
        return None
    if text.startswith("class_"):
        suffix = text.split("_", 1)[1].strip()
        if suffix.isdigit():
            return int(suffix)
        return None
    if text.isdigit():
        return int(text)
    return None


def resolve_attack_label(raw: str | None) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    class_idx = _extract_class_index(text)
    if class_idx is not None and class_idx in ATTACK_TYPES:
        return str(ATTACK_TYPES[class_idx])
    return text


def normalize_attack_label(raw: str | None) -> str:
    label = resolve_attack_label(raw).strip().lower().replace("-", "_").replace(" ", "_")
    if not label:
        return ""
    alias = {
        "recon_portscan": "recon",
        "recon_hostdiscovery": "recon",
        "recon_pingsweep": "recon",
        "recon_osscan": "recon",
        "vulnerabilityscan": "recon",
        "dictionarybruteforce": "brute_force",
        "webattack": "web_attack",
        "sqlinjection": "sql_injection",
        "uploading_attack": "web_attack",
        "commandinjection": "web_attack",
        "browserhijacking": "web_attack",
        "mitm_arpspoofing": "lateral_movement",
        "backdoor_malware": "malware_c2",
        "mirai_greeth_flood": "botnet",
        "mirai_greip_flood": "botnet",
        "mirai_udpplain": "botnet",
        "unknown_attack": "needs_review",
        "unknown_suspect": "needs_review",
        "unknown": "needs_review",
    }
    mapped = alias.get(label)
    if mapped:
        return mapped
    if label.startswith("ddos_"):
        return "ddos"
    if label.startswith("dos_"):
        return "dos"
    if label.startswith("recon_"):
        return "recon"
    return label


def _to_pred_is_attack(prediction: dict[str, Any]) -> int:
    val = prediction.get("pred_is_attack")
    if val is not None:
        try:
            return 1 if int(val) == 1 else 0
        except Exception:
            pass
    decision = str(prediction.get("binary_decision") or "").lower()
    return 1 if decision == "attack" else 0


def _to_confidence(prediction: dict[str, Any]) -> float:
    try:
        return float(prediction.get("confidence"))
    except Exception:
        pass
    try:
        return float(prediction.get("binary_attack_confidence") or 0.0)
    except Exception:
        return 0.0


def _should_bypass_whitelist(pred_is_attack: int, confidence: float, normalized_label: str) -> tuple[bool, str]:
    if pred_is_attack != 1:
        return False, ""
    if normalized_label in WHITELIST_BYPASS_LABELS and confidence >= 0.80:
        return True, f"whitelist_bypass_label={normalized_label}"
    if confidence >= WHITELIST_BYPASS_CONFIDENCE:
        return True, f"whitelist_bypass_confidence>={WHITELIST_BYPASS_CONFIDENCE:.2f}"
    return False, ""


def _make_decision(
    *,
    threshold_level: str,
    decision: str,
    playbook_id: str,
    action_result: str,
    pred_is_attack: int,
    confidence: float,
    display_label: str,
    normalized_label: str,
    policy_reason: str,
    whitelist_rule: dict[str, Any] | None = None,
    whitelist_overridden: bool = False,
    whitelist_override_reason: str = "",
) -> dict[str, Any]:
    return {
        "threshold_level": threshold_level,
        "decision": decision,
        "playbook_id": playbook_id,
        "action_result": action_result,
        "pred_is_attack": int(1 if pred_is_attack == 1 else 0),
        "confidence": float(confidence),
        "pred_label": display_label,
        "predicted_label": display_label,
        "pred_label_normalized": normalized_label,
        "policy_reason": policy_reason,
        "whitelist_rule": whitelist_rule,
        "whitelist_overridden": bool(whitelist_overridden),
        "whitelist_override_reason": whitelist_override_reason,
    }


def apply_threshold_policy(
    prediction: dict[str, Any],
    *,
    src_ip: str = "",
    whitelist_matcher: Callable[[str | None], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    pred_is_attack = _to_pred_is_attack(prediction)
    confidence = _to_confidence(prediction)
    raw_multiclass_label = str(prediction.get("multiclass_label") or "")
    raw_label = str(prediction.get("pred_label") or raw_multiclass_label or "")
    display_label = resolve_attack_label(raw_label)
    normalized_label = normalize_attack_label(display_label)
    policy_label = normalized_label
    untrusted_top1_label = ""

    # Keep policy conservative (needs_review), but show top-1 label in UI for better operator context.
    if raw_multiclass_label.strip().lower() == "needs_review":
        top1 = resolve_attack_label(prediction.get("multiclass_top1_label"))
        if top1:
            display_label = top1
            untrusted_top1_label = top1
            policy_label = "needs_review"
            normalized_label = normalize_attack_label(display_label)

    if pred_is_attack != 1 and not display_label:
        display_label = "benign"
    elif pred_is_attack == 1 and not display_label:
        display_label = "needs_review"
        normalized_label = "needs_review"

    matcher = whitelist_matcher or match_whitelist
    whitelist_rule = None
    if src_ip:
        try:
            whitelist_rule = matcher(src_ip)
        except Exception:
            whitelist_rule = None
    whitelist_overridden = False
    whitelist_override_reason = ""

    if whitelist_rule:
        whitelist_overridden, whitelist_override_reason = _should_bypass_whitelist(
            pred_is_attack, confidence, policy_label
        )
        if not whitelist_overridden:
            whitelist_label = display_label or ("benign" if pred_is_attack == 0 else "whitelisted_attack")
            return _make_decision(
                threshold_level="T0",
                decision="whitelist_no_action",
                playbook_id="none",
                action_result="whitelist",
                pred_is_attack=pred_is_attack,
                confidence=confidence,
                display_label=whitelist_label,
                normalized_label=normalized_label or ("benign" if pred_is_attack == 0 else "whitelisted_attack"),
                policy_reason="whitelist_match",
                whitelist_rule=whitelist_rule,
                whitelist_overridden=False,
                whitelist_override_reason="",
            )

    if pred_is_attack == 0:
        return _make_decision(
            threshold_level="T0",
            decision="no_action",
            playbook_id="none",
            action_result="none",
            pred_is_attack=0,
            confidence=confidence,
            display_label=display_label or "benign",
            normalized_label=normalized_label or "benign",
            policy_reason="binary_benign",
            whitelist_rule=whitelist_rule,
            whitelist_overridden=whitelist_overridden,
            whitelist_override_reason=whitelist_override_reason,
        )

    if confidence < 0.70:
        return _make_decision(
            threshold_level="T1",
            decision="alert_only",
            playbook_id="alert_only.yml",
            action_result="none",
            pred_is_attack=1,
            confidence=confidence,
            display_label=display_label or "needs_review",
            normalized_label=normalized_label or "needs_review",
            policy_reason="attack_confidence_below_0.70",
            whitelist_rule=whitelist_rule,
            whitelist_overridden=whitelist_overridden,
            whitelist_override_reason=whitelist_override_reason,
        )

    if policy_label in T2_BLOCK_IP_LABELS:
        return _make_decision(
            threshold_level="T2",
            decision="controlled_response",
            playbook_id="block_ip.yml",
            action_result="pending",
            pred_is_attack=1,
            confidence=confidence,
            display_label=display_label,
            normalized_label=normalized_label,
            policy_reason=(
                f"t2_block_ip_label_match;untrusted_top1={untrusted_top1_label}"
                if untrusted_top1_label
                else "t2_block_ip_label_match"
            ),
            whitelist_rule=whitelist_rule,
            whitelist_overridden=whitelist_overridden,
            whitelist_override_reason=whitelist_override_reason,
        )

    if policy_label in T2_WEB_CONTAIN_LABELS:
        return _make_decision(
            threshold_level="T2",
            decision="controlled_response",
            playbook_id="contain_web_attack.yml",
            action_result="pending",
            pred_is_attack=1,
            confidence=confidence,
            display_label=display_label,
            normalized_label=normalized_label,
            policy_reason=(
                f"t2_web_contain_label_match;untrusted_top1={untrusted_top1_label}"
                if untrusted_top1_label
                else "t2_web_contain_label_match"
            ),
            whitelist_rule=whitelist_rule,
            whitelist_overridden=whitelist_overridden,
            whitelist_override_reason=whitelist_override_reason,
        )

    if policy_label in T2_DNS_LABELS:
        return _make_decision(
            threshold_level="T2",
            decision="controlled_response",
            playbook_id="mitigate_dns_tunnel.yml",
            action_result="pending",
            pred_is_attack=1,
            confidence=confidence,
            display_label=display_label,
            normalized_label=normalized_label,
            policy_reason=(
                f"t2_dns_label_match;untrusted_top1={untrusted_top1_label}"
                if untrusted_top1_label
                else "t2_dns_label_match"
            ),
            whitelist_rule=whitelist_rule,
            whitelist_overridden=whitelist_overridden,
            whitelist_override_reason=whitelist_override_reason,
        )

    if policy_label in T3_DOS_LABELS and confidence >= 0.80:
        return _make_decision(
            threshold_level="T3",
            decision="auto_response",
            playbook_id="isolate_service.yml",
            action_result="pending",
            pred_is_attack=1,
            confidence=confidence,
            display_label=display_label,
            normalized_label=normalized_label,
            policy_reason=(
                f"t3_dos_label_and_confidence;untrusted_top1={untrusted_top1_label}"
                if untrusted_top1_label
                else "t3_dos_label_and_confidence"
            ),
            whitelist_rule=whitelist_rule,
            whitelist_overridden=whitelist_overridden,
            whitelist_override_reason=whitelist_override_reason,
        )

    if policy_label in T3_MALWARE_LABELS and confidence >= 0.80:
        return _make_decision(
            threshold_level="T3",
            decision="auto_response",
            playbook_id="mitigate_malware_c2.yml",
            action_result="pending",
            pred_is_attack=1,
            confidence=confidence,
            display_label=display_label,
            normalized_label=normalized_label,
            policy_reason=(
                f"t3_malware_label_and_confidence;untrusted_top1={untrusted_top1_label}"
                if untrusted_top1_label
                else "t3_malware_label_and_confidence"
            ),
            whitelist_rule=whitelist_rule,
            whitelist_overridden=whitelist_overridden,
            whitelist_override_reason=whitelist_override_reason,
        )

    if policy_label in T3_LATERAL_LABELS and confidence >= 0.80:
        return _make_decision(
            threshold_level="T3",
            decision="auto_response",
            playbook_id="mitigate_lateral_movement.yml",
            action_result="pending",
            pred_is_attack=1,
            confidence=confidence,
            display_label=display_label,
            normalized_label=normalized_label,
            policy_reason=(
                f"t3_lateral_label_and_confidence;untrusted_top1={untrusted_top1_label}"
                if untrusted_top1_label
                else "t3_lateral_label_and_confidence"
            ),
            whitelist_rule=whitelist_rule,
            whitelist_overridden=whitelist_overridden,
            whitelist_override_reason=whitelist_override_reason,
        )

    return _make_decision(
        threshold_level="T1",
        decision="alert_only",
        playbook_id="alert_only.yml",
        action_result="none",
        pred_is_attack=1,
        confidence=confidence,
        display_label=display_label or "needs_review",
        normalized_label=normalized_label or "needs_review",
        policy_reason=(
            f"fallback_alert_only;untrusted_top1={untrusted_top1_label}"
            if untrusted_top1_label
            else "fallback_alert_only"
        ),
        whitelist_rule=whitelist_rule,
        whitelist_overridden=whitelist_overridden,
        whitelist_override_reason=whitelist_override_reason,
    )


def recommended_actions_for_threshold(
    *,
    threshold_level: str | None,
    decision: str | None,
    whitelist_rule: dict[str, Any] | None = None,
) -> list[str]:
    level = str(threshold_level or "").upper().strip()
    decision_text = str(decision or "").strip().lower()
    if whitelist_rule or decision_text == "whitelist_no_action":
        return []
    if level == "T3":
        return ["review", "respond"]
    if level == "T2":
        return ["review"]
    return []
