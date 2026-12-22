"""Bounded read-only workflow for explaining one captured network snapshot.

The named roles are deterministic analyzers, not autonomous LLM agents. They only
consume the selected event and the existing DShield feed lookup, which matches
addresses locally. The result is explanatory context, never a label or verdict.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .labeling_tools import snapshot_facts
from .network_threat_intel import lookup_dshield


def _telemetry_role(event: dict) -> dict:
    facts = snapshot_facts(event)
    snapshot = event.get("snapshot") or {}
    process_names = {str(item.get("id")): item.get("process_names") or []
                     for item in (snapshot.get("remote_endpoints") or []) if isinstance(item, dict)}
    for endpoint in facts["endpoints"]:
        endpoint["processes"] = process_names.get(endpoint["id"], [])
    return {
        "role": "telemetry",
        "facts": facts,
        "snapshot_signals": {
            key: snapshot.get(key)
            for key in ("remote_endpoint_count", "active_connection_count", "port_scan_suspected_count",
                        "suspicious_port_match_count", "traffic_anomaly", "connection_coverage")
            if key in snapshot
        },
    }


def _signal_role(telemetry: dict) -> dict:
    indicators = list(telemetry["facts"].get("indicators") or [])
    top = telemetry.get("snapshot_signals") or {}
    if top.get("port_scan_suspected_count"):
        indicators.append({"endpoint": "snapshot", "note":
                           f"признак: счётчик обнаружения разных портов = {top['port_scan_suspected_count']} "
                           "(источник snapshot.port_scan_suspected_count; сам по себе не подтверждает скан)"})
    if top.get("suspicious_port_match_count"):
        indicators.append({"endpoint": "snapshot", "note":
                           f"признак: совпадений с перечнем подозрительных портов = "
                           f"{top['suspicious_port_match_count']} (контекстный сигнал, не вердикт)"})
    return {"role": "signals", "indicators": indicators}


def _intel_role(event: dict, cache_path: Path) -> dict:
    endpoints = (event.get("snapshot") or {}).get("remote_endpoints") or []
    intel = lookup_dshield(endpoints, cache_path)
    return {"role": "threat_context", "result": intel}


def build_snapshot_assessment(event: dict, *, cache_path: Path) -> dict:
    """Run three bounded, deterministic read-only roles and assemble a cited operator brief."""
    snapshot = event.get("snapshot")
    canonical = json.dumps(snapshot, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    actual_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if not isinstance(event.get("snapshot_sha256"), str) or actual_hash != event["snapshot_sha256"].lower():
        raise ValueError("snapshot_hash_mismatch")
    telemetry = _telemetry_role(event)
    signals = _signal_role(telemetry)
    try:
        intel = _intel_role(event, Path(cache_path))
    except Exception as error:  # noqa: BLE001 — optional context must not hide local telemetry
        intel = {"role": "threat_context", "result": {"status": "unavailable",
                 "error": type(error).__name__, "matches": [], "source": "DShield"}}

    facts = telemetry["facts"]
    lines = [
        "СВОДКА ПО СНИМКУ · автоматическая структурированная справка",
        f"Событие: {event.get('event_id', '—')}",
        f"Время UTC: {event.get('captured_at_utc', '—')}",
        f"SHA-256 снимка: {event.get('snapshot_sha256', '—')}",
        f"Наблюдаемых удалённых адресов: {len(facts['endpoints'])}",
        "",
        "РОЛЬ 1 — Факты телеметрии",
    ]
    for endpoint in facts["endpoints"][:40]:
        processes = ", ".join(endpoint.get("processes") or []) or "не указаны"
        ports = ", ".join(str(port) for port in (endpoint.get("ports_sample") or [])[:12]) or "нет примеров"
        lines.append(
            f"• {endpoint.get('remote_ip') or 'адрес неизвестен'} [{endpoint.get('scope') or 'scope неизвестен'}]"
            f"; соединений {endpoint.get('connection_count')}; удалённых портов "
            f"{endpoint.get('distinct_remote_ports')}; примеры: {ports}; процессы: {processes}."
        )
    lines.extend(["", "РОЛЬ 2 — Наблюдаемые признаки"])
    if signals["indicators"]:
        lines.extend(f"• {item['note']} (endpoint: {item['endpoint']})" for item in signals["indicators"][:80])
    else:
        lines.append("• По встроенным правилам явных признаков не найдено. Это не доказывает безопасность.")

    ti = intel["result"]
    lines.extend(["", "РОЛЬ 3 — Контекст DShield"])
    if ti.get("matches"):
        for match in ti["matches"][:40]:
            lines.append(f"• {match['remote_ip']} совпал с {match['cidr']} из списка DShield; "
                         f"сообщено целей: {match.get('targets_reported')}; сеть: "
                         f"{match.get('network_name') or 'не указана'}; страна: {match.get('country') or 'не указана'}.")
    else:
        lines.append(f"• Совпадений нет или источник недоступен (статус: {ti.get('status', 'unknown')}).")
    lines.append(f"• Источник: {ti.get('source_url', 'DShield')}; проверено UTC: {ti.get('checked_at_utc') or 'нет данных'}.")
    if ti.get("feed_sha256"):
        lines.append(f"• SHA-256 фида DShield: {ti['feed_sha256']}.")

    lines.extend([
        "",
        "КООРДИНАТОР — Итог",
        "Это объяснение только наблюдаемых данных. Оно не определяет метку, не подтверждает инцидент, "
        "не обучает модель и не меняет сетевые правила. Отсутствие совпадения с DShield не означает, "
        "что адрес безопасен. Для вывода нужна независимая проверка и свидетельство.",
        "",
        "Источники фактов: NetworkEventLog snapshot; поля адресов, портов, процессов и состояний; "
        "DShield top-20 /24 feed, сопоставление локально.",
    ])
    return {"event_id": event.get("event_id"), "snapshot_sha256": event.get("snapshot_sha256"),
            "roles": [telemetry, signals, intel], "report": "\n".join(lines), "decision": None,
            "side_effects": "No label, verdict, firewall change, or packet capture was written or started. "
                            "DShield feed cache may be refreshed locally; observed IPs are matched locally and not sent."}
