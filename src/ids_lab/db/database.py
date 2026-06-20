from __future__ import annotations

import json
import ipaddress
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable

from ids_lab.core.config import DB_PATH, ensure_dirs


def _row_factory(cursor, row):
    return {cursor.description[idx][0]: row[idx] for idx in range(len(row))}


@contextmanager
def get_conn(db_path: Path | str = DB_PATH):
    ensure_dirs()
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = _row_factory
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            PRAGMA journal_mode=WAL;

            CREATE TABLE IF NOT EXISTS raw_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                source_type TEXT NOT NULL,
                source_host TEXT,
                severity TEXT,
                event_type TEXT,
                message TEXT,
                raw_payload TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                pcap_file TEXT,
                metadata_json TEXT
            );

            CREATE TABLE IF NOT EXISTS normalized_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                raw_event_id INTEGER,
                event_name TEXT,
                normalized_json TEXT,
                FOREIGN KEY(raw_event_id) REFERENCES raw_events(id)
            );

            CREATE TABLE IF NOT EXISTS inference_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                pcap_file TEXT NOT NULL,
                features_csv TEXT,
                flow_count INTEGER DEFAULT 0,
                src_ip TEXT,
                dst_ip TEXT,
                predicted_binary TEXT,
                binary_confidence REAL,
                predicted_label TEXT,
                multiclass_confidence REAL,
                traffic_score REAL,
                corroboration_score REAL,
                decision_score REAL,
                decision_level TEXT,
                top_window_json TEXT,
                metrics_json TEXT,
                notes_json TEXT,
                status TEXT DEFAULT 'completed'
            );

            CREATE TABLE IF NOT EXISTS actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                inference_id INTEGER,
                action_type TEXT NOT NULL,
                src_ip TEXT,
                target_host TEXT,
                playbook_name TEXT,
                status TEXT,
                command TEXT,
                stdout TEXT,
                stderr TEXT,
                return_code INTEGER,
                metadata_json TEXT,
                FOREIGN KEY(inference_id) REFERENCES inference_results(id)
            );

            CREATE TABLE IF NOT EXISTS active_mitigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                inference_id INTEGER,
                action_id INTEGER,
                src_ip TEXT NOT NULL,
                target_host TEXT,
                playbook_name TEXT,
                release_playbook TEXT,
                predicted_label TEXT,
                decision_level TEXT,
                applied_at TEXT NOT NULL DEFAULT (datetime('now')),
                expires_at TEXT,
                released_at TEXT,
                release_status TEXT,
                release_detail TEXT,
                metadata_json TEXT
            );

            CREATE TABLE IF NOT EXISTS thresholds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                metric_name TEXT NOT NULL,
                metric_value REAL,
                threshold_value REAL,
                context_json TEXT
            );

            CREATE TABLE IF NOT EXISTS whitelist_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                value TEXT NOT NULL UNIQUE,
                value_type TEXT NOT NULL DEFAULT 'cidr',
                reason TEXT,
                owner TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                expires_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_raw_events_created_at ON raw_events(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_inference_results_created_at ON inference_results(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_actions_created_at ON actions(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_actions_src_ip ON actions(src_ip, action_type, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_active_mitigations_open ON active_mitigations(released_at, expires_at);
            CREATE INDEX IF NOT EXISTS idx_thresholds_created_at ON thresholds(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_whitelist_rules_enabled ON whitelist_rules(enabled);
            """
        )


def insert_raw_event(
    *,
    source_type: str,
    source_host: str | None = None,
    severity: str | None = None,
    event_type: str | None = None,
    message: str | None = None,
    raw_payload: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    pcap_file: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO raw_events (
                source_type, source_host, severity, event_type, message,
                raw_payload, src_ip, dst_ip, pcap_file, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                source_type,
                source_host,
                severity,
                event_type,
                message,
                raw_payload,
                src_ip,
                dst_ip,
                pcap_file,
                json.dumps(metadata or {}, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)


def insert_inference(record: dict[str, Any]) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO inference_results (
                pcap_file, features_csv, flow_count, src_ip, dst_ip,
                predicted_binary, binary_confidence, predicted_label, multiclass_confidence,
                traffic_score, corroboration_score, decision_score, decision_level,
                top_window_json, metrics_json, notes_json, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.get("pcap_file"),
                record.get("features_csv"),
                record.get("flow_count", 0),
                record.get("src_ip"),
                record.get("dst_ip"),
                record.get("predicted_binary"),
                record.get("binary_confidence"),
                record.get("predicted_label"),
                record.get("multiclass_confidence"),
                record.get("traffic_score"),
                record.get("corroboration_score"),
                record.get("decision_score"),
                record.get("decision_level"),
                json.dumps(record.get("top_window") or {}, ensure_ascii=False),
                json.dumps(record.get("metrics") or {}, ensure_ascii=False),
                json.dumps(record.get("notes") or [], ensure_ascii=False),
                record.get("status", "completed"),
            ),
        )
        return int(cur.lastrowid)


def insert_action(record: dict[str, Any]) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO actions (
                inference_id, action_type, src_ip, target_host, playbook_name,
                status, command, stdout, stderr, return_code, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.get("inference_id"),
                record.get("action_type"),
                record.get("src_ip"),
                record.get("target_host"),
                record.get("playbook_name"),
                record.get("status"),
                record.get("command"),
                record.get("stdout"),
                record.get("stderr"),
                record.get("return_code"),
                json.dumps(record.get("metadata") or {}, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)


# ---------------------------------------------------------------------------
# Cooldown & rollback (auto-response safety, see docs/mo_ta_lab.md §5.4)
# ---------------------------------------------------------------------------
def recent_successful_action(
    src_ip: str | None,
    action_type: str,
    within_seconds: int,
    *,
    target_host: str | None = None,
) -> dict[str, Any] | None:
    """Most recent successful action on this IP inside the cooldown window."""
    if not src_ip or within_seconds <= 0:
        return None
    query = (
        "SELECT id, created_at, action_type, src_ip, target_host, playbook_name, status "
        "FROM actions "
        "WHERE src_ip = ? AND action_type = ? AND status = 'success' "
        "AND created_at > datetime('now', ?) "
    )
    params: list[Any] = [src_ip, action_type, f"-{int(within_seconds)} seconds"]
    if target_host:
        query += "AND target_host = ? "
        params.append(target_host)
    query += "ORDER BY id DESC LIMIT 1"
    return fetch_one(query, params)


def register_mitigation(
    *,
    src_ip: str,
    target_host: str | None,
    playbook_name: str | None,
    release_playbook: str | None,
    ttl_seconds: int,
    inference_id: int | None = None,
    action_id: int | None = None,
    predicted_label: str | None = None,
    decision_level: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> int:
    """Record an applied block so a reaper can auto-release it after the TTL."""
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO active_mitigations (
                inference_id, action_id, src_ip, target_host, playbook_name,
                release_playbook, predicted_label, decision_level, expires_at, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, datetime('now', ?), ?)
            """,
            (
                inference_id,
                action_id,
                src_ip,
                target_host,
                playbook_name,
                release_playbook,
                predicted_label,
                decision_level,
                f"+{int(ttl_seconds)} seconds",
                json.dumps(metadata or {}, ensure_ascii=False),
            ),
        )
        return int(cur.lastrowid)


def list_active_mitigations(src_ip: str | None = None) -> list[dict[str, Any]]:
    query = (
        "SELECT * FROM active_mitigations WHERE released_at IS NULL "
    )
    params: tuple[Any, ...] = ()
    if src_ip:
        query += "AND src_ip = ? "
        params = (src_ip,)
    query += "ORDER BY id DESC"
    return fetch_all(query, params)


def list_expired_mitigations() -> list[dict[str, Any]]:
    """Active blocks whose TTL has elapsed and are ready to be released."""
    return fetch_all(
        """
        SELECT * FROM active_mitigations
        WHERE released_at IS NULL
          AND expires_at IS NOT NULL
          AND datetime(expires_at) <= datetime('now')
        ORDER BY id ASC
        """
    )


def mark_mitigation_released(mitigation_id: int, status: str, detail: str | None = None) -> None:
    with get_conn() as conn:
        conn.execute(
            """
            UPDATE active_mitigations
            SET released_at = datetime('now'), release_status = ?, release_detail = ?
            WHERE id = ?
            """,
            (status, (detail or "")[:4000], int(mitigation_id)),
        )


def insert_threshold(metric_name: str, metric_value: float, threshold_value: float, context: dict[str, Any] | None = None) -> int:
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO thresholds (metric_name, metric_value, threshold_value, context_json)
            VALUES (?, ?, ?, ?)
            """,
            (metric_name, metric_value, threshold_value, json.dumps(context or {}, ensure_ascii=False)),
        )
        return int(cur.lastrowid)


def _normalize_whitelist_value(value: str) -> tuple[str, str]:
    raw = str(value or "").strip()
    if not raw:
        raise ValueError("whitelist value is required")
    try:
        if "/" in raw:
            return str(ipaddress.ip_network(raw, strict=False)), "cidr"
        return str(ipaddress.ip_address(raw)), "ip"
    except ValueError as exc:
        raise ValueError(f"invalid IP/CIDR whitelist value: {raw}") from exc


def upsert_whitelist_rule(
    *,
    value: str,
    reason: str | None = None,
    owner: str | None = None,
    enabled: bool = True,
    expires_at: str | None = None,
) -> int:
    normalized_value, value_type = _normalize_whitelist_value(value)
    with get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO whitelist_rules (value, value_type, reason, owner, enabled, expires_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(value) DO UPDATE SET
                value_type=excluded.value_type,
                reason=excluded.reason,
                owner=excluded.owner,
                enabled=excluded.enabled,
                expires_at=excluded.expires_at
            """,
            (normalized_value, value_type, reason, owner, 1 if enabled else 0, expires_at),
        )
        if cur.lastrowid:
            return int(cur.lastrowid)
        row = conn.execute("SELECT id FROM whitelist_rules WHERE value = ?", (normalized_value,)).fetchone()
        return int(row["id"])


def set_whitelist_rule_enabled(rule_id: int, enabled: bool) -> None:
    with get_conn() as conn:
        conn.execute(
            "UPDATE whitelist_rules SET enabled = ? WHERE id = ?",
            (1 if enabled else 0, int(rule_id)),
        )


def delete_whitelist_rule(rule_id: int) -> None:
    with get_conn() as conn:
        conn.execute("DELETE FROM whitelist_rules WHERE id = ?", (int(rule_id),))


def list_whitelist_rules(include_disabled: bool = False) -> list[dict[str, Any]]:
    query = """
        SELECT id, created_at, value, value_type, reason, owner, enabled, expires_at
        FROM whitelist_rules
    """
    params: tuple[Any, ...] = ()
    if not include_disabled:
        query += " WHERE enabled = 1"
    query += " ORDER BY enabled DESC, id DESC"
    return fetch_all(query, params)


def match_whitelist(src_ip: str | None) -> dict[str, Any] | None:
    if not src_ip:
        return None
    try:
        ip = ipaddress.ip_address(str(src_ip).strip())
    except ValueError:
        return None

    rows = fetch_all(
        """
        SELECT id, created_at, value, value_type, reason, owner, enabled, expires_at
        FROM whitelist_rules
        WHERE enabled = 1
          AND (expires_at IS NULL OR expires_at = '' OR datetime(expires_at) > datetime('now'))
        ORDER BY id DESC
        """
    )
    for row in rows:
        value = str(row.get("value") or "")
        try:
            if row.get("value_type") == "ip" and ip == ipaddress.ip_address(value):
                return row
            if ip in ipaddress.ip_network(value, strict=False):
                return row
        except ValueError:
            continue
    return None


def fetch_all(query: str, params: Iterable[Any] = ()) -> list[dict[str, Any]]:
    with get_conn() as conn:
        return list(conn.execute(query, tuple(params)).fetchall())


def fetch_one(query: str, params: Iterable[Any] = ()) -> dict[str, Any] | None:
    with get_conn() as conn:
        return conn.execute(query, tuple(params)).fetchone()


def get_summary() -> dict[str, Any]:
    with get_conn() as conn:
        counts = {}
        for table in ["raw_events", "normalized_events", "inference_results", "actions", "thresholds", "whitelist_rules"]:
            counts[table] = conn.execute(f"SELECT COUNT(*) AS c FROM {table}").fetchone()["c"]
        latest_inference = conn.execute(
            """
            SELECT id, created_at, predicted_binary, predicted_label, decision_level, decision_score
            FROM inference_results ORDER BY id DESC LIMIT 1
            """
        ).fetchone()
        return {**counts, "latest_inference": latest_inference}


def get_latest_raw_events(limit: int = 20) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT id, created_at, source_type, source_host, severity, event_type, message, src_ip, dst_ip, pcap_file
        FROM raw_events ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )


def get_latest_inferences(limit: int = 20) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT id, created_at, pcap_file, flow_count, src_ip, dst_ip, predicted_binary,
               binary_confidence, COALESCE(predicted_label, predicted_binary, 'unknown') AS predicted_label, multiclass_confidence,
               traffic_score, corroboration_score, decision_score, decision_level, status
        FROM inference_results ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )


def get_latest_actions(limit: int = 20) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT id, created_at, inference_id, action_type, src_ip, target_host,
               playbook_name, status, return_code
        FROM actions ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )


def get_latest_thresholds(limit: int = 20) -> list[dict[str, Any]]:
    return fetch_all(
        """
        SELECT id, created_at, metric_name, metric_value, threshold_value, context_json
        FROM thresholds ORDER BY id DESC LIMIT ?
        """,
        (limit,),
    )
