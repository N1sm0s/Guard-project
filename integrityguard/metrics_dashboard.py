"""Static HTML dashboard for the runtime evidence database.

Reads the evidence DB read-only (through runtime_summary for the figures and a direct
read-only query for the latency series) and renders one self-contained HTML page with inline
SVG. No external scripts, styles or network calls.
"""
from __future__ import annotations

import html
import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from integrityguard.network_runtime_evidence import runtime_summary

GATE_PATH = Path(__file__).resolve().parents[1] / "docs" / "release-gate-status.json"
_STATUS_LABELS = {"passed": ("пройдено", "ok"), "failed": ("не пройдено", "bad"), "open": ("открыто", "")}

_SERIES_LIMIT = 500
_CHART_W, _CHART_H, _PAD = 800, 220, 36

_CSS = """
:root { --bg:#f6f7f9; --card:#ffffff; --ink:#1d2430; --muted:#5f6b7a; --line:#d9dee6; --accent:#2b6cb0; --ok:#2f855a; --bad:#c53030; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { --bg:#14171c; --card:#1d222a; --ink:#e6eaf0; --muted:#9aa5b4; --line:#2e3642; --accent:#63a4e8; --ok:#68d391; --bad:#fc8181; } }
:root[data-theme="dark"] { --bg:#14171c; --card:#1d222a; --ink:#e6eaf0; --muted:#9aa5b4; --line:#2e3642; --accent:#63a4e8; --ok:#68d391; --bad:#fc8181; }
body { margin:0; padding:24px 16px; background:var(--bg); color:var(--ink); font:15px/1.45 system-ui, "Segoe UI", sans-serif; }
main { max-width:960px; margin:0 auto; }
h1 { font-size:22px; margin:0 0 4px; }
h2 { font-size:16px; margin:24px 0 8px; }
.note { color:var(--muted); margin:0 0 16px; }
.grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(160px,1fr)); gap:10px; }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px; }
.label { color:var(--muted); font-size:13px; }
.value { font-size:22px; font-weight:600; margin-top:2px; }
.ok { color:var(--ok); } .bad { color:var(--bad); }
svg { width:100%; height:auto; display:block; }
table { width:100%; border-collapse:collapse; }
td { padding:6px 4px; border-bottom:1px solid var(--line); }
td.n { text-align:right; font-variant-numeric:tabular-nums; width:90px; }
.bar { height:8px; background:var(--accent); border-radius:4px; }
footer { color:var(--muted); font-size:13px; margin-top:24px; }
"""


def load_latency_series(db_path: str | Path, limit: int = _SERIES_LIMIT) -> list[tuple[str, float]]:
    """Latest inference timings as (observed_at_utc, inference_ms), oldest first. Read-only."""
    db_path = Path(db_path)
    if not db_path.is_file():
        return []
    try:
        with closing(sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True, timeout=10)) as db:
            rows = db.execute(
                "SELECT observed_at_utc, inference_ms FROM "
                "(SELECT seq, observed_at_utc, inference_ms FROM flow_inference_samples "
                " ORDER BY seq DESC LIMIT ?) ORDER BY observed_at_utc",
                (limit,),
            ).fetchall()
    except sqlite3.OperationalError:  # database exists but the table is not created yet
        return []
    return [(ts, float(ms)) for ts, ms in rows]


def _fmt(value, digits: int = 0) -> str:
    if value is None:
        return "нет данных"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return f"{value:,}".replace(",", " ")


def _kpi(label: str, value: str, cls: str = "") -> str:
    return (f'<div class="card"><div class="label">{html.escape(label)}</div>'
            f'<div class="value {cls}">{html.escape(value)}</div></div>')


def _latency_svg(series: list[tuple[str, float]]) -> str:
    if len(series) < 2:
        return '<p class="note">Недостаточно точек для графика.</p>'
    values = [ms for _, ms in series]
    lo, hi = min(values), max(values)
    span = (hi - lo) or 1.0
    inner_w, inner_h = _CHART_W - 2 * _PAD, _CHART_H - 2 * _PAD
    points = []
    for i, ms in enumerate(values):
        x = _PAD + inner_w * i / (len(values) - 1)
        y = _PAD + inner_h * (1 - (ms - lo) / span)
        points.append(f"{x:.1f},{y:.1f}")
    return (
        f'<svg viewBox="0 0 {_CHART_W} {_CHART_H}" role="img" aria-label="Задержка инференса по времени">'
        f'<line x1="{_PAD}" y1="{_PAD}" x2="{_PAD}" y2="{_CHART_H - _PAD}" stroke="currentColor" opacity=".3"/>'
        f'<line x1="{_PAD}" y1="{_CHART_H - _PAD}" x2="{_CHART_W - _PAD}" y2="{_CHART_H - _PAD}" stroke="currentColor" opacity=".3"/>'
        f'<text x="4" y="{_PAD + 4}" font-size="11" fill="currentColor">{hi:.2f} мс</text>'
        f'<text x="4" y="{_CHART_H - _PAD}" font-size="11" fill="currentColor">{lo:.2f} мс</text>'
        f'<text x="{_PAD}" y="{_CHART_H - 8}" font-size="11" fill="currentColor">'
        f'{html.escape(series[0][0])}</text>'
        f'<text x="{_CHART_W - _PAD}" y="{_CHART_H - 8}" font-size="11" text-anchor="end" fill="currentColor">'
        f'{html.escape(series[-1][0])}</text>'
        f'<polyline fill="none" stroke="var(--accent)" stroke-width="1.5" points="{" ".join(points)}"/>'
        "</svg>"
    )


def _status_rows(counts: dict) -> str:
    if not counts:
        return '<tr><td>нет данных</td></tr>'
    top = max(counts.values()) or 1
    rows = []
    for status, count in sorted(counts.items(), key=lambda kv: -kv[1]):
        width = max(2, round(100 * count / top))
        rows.append(f'<tr><td>{html.escape(str(status))}</td>'
                    f'<td><div class="bar" style="width:{width}%"></div></td>'
                    f'<td class="n">{_fmt(count)}</td></tr>')
    return "".join(rows)


def _gate_section(gate_path: Path) -> str:
    thresholds = ('<p class="note">Пороги версии 2 (для регистраций с 02.12.2026): '
                  'нижняя граница recall ≥ 60%, верхняя граница FPR ≤ 1%. '
                  'Блокировка выключена; допуск на этом не включает её.</p>')
    try:
        data = json.loads(Path(gate_path).read_text(encoding="utf-8"))
        stages = data["stages"]
    except (OSError, ValueError, KeyError, TypeError):
        return f'<h2>Допуск (release gate v2)</h2>{thresholds}<p class="note">Статус допуска не задан.</p>'
    rows = []
    for stage in stages:
        label, cls = _STATUS_LABELS.get(stage.get("status"), ("неизвестно", ""))
        rows.append(f'<tr><td>{html.escape(str(stage.get("id", "")))}</td>'
                    f'<td>{html.escape(str(stage.get("title", "")))}</td>'
                    f'<td class="{cls}">{label}</td></tr>')
    passed = sum(1 for stage in stages if stage.get("status") == "passed")
    return (f'<h2>Допуск (release gate v2)</h2>{thresholds}'
            f'<p>Пройдено этапов: {passed} из {len(stages)}</p>'
            f'<div class="card"><table>{"".join(rows)}</table></div>')


def build_dashboard_html(db_path: str | Path, title: str = "IntegrityGuard: метрики runtime-оценки",
                         gate_path: str | Path = GATE_PATH) -> str:
    db_path = Path(db_path)
    summary = runtime_summary(db_path)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    esc_title = html.escape(title)
    gate = _gate_section(Path(gate_path))

    if summary.get("sample_count", 0) == 0:
        body = ('<p class="note">Нет данных: в базе нет выборок инференса. '
                'Панель заполнится после первой записи.</p>' + gate)
        return _page(esc_title, body, now)

    integrity_ok = summary.get("integrity_valid") is True
    integrity = ('<span class="ok">проверена</span>' if integrity_ok
                 else '<span class="bad">нарушена</span>')
    kpis = [
        _kpi("Выборок инференса", _fmt(summary["sample_count"])),
        _kpi("p95 задержки, мс", _fmt(summary.get("p95_inference_ms"), 2)),
        _kpi("Сегментов захвата", _fmt(summary.get("capture_segment_count"))),
        _kpi("Потоков всего", _fmt(summary.get("captured_flow_count"))),
        _kpi("Полных потоков", _fmt(summary.get("complete_flow_count"))),
        _kpi("Нагрузочный тест", "не проводился" if not summary.get("target_load_tested") else "да",
             "bad" if not summary.get("target_load_tested") else "ok"),
    ]
    body = (
        '<p class="note">Это не нагрузочный тест: данные — реальные наблюдения Pktmon, '
        'а не контролируемая проверка под нагрузкой.</p>'
        f'<p>Целостность цепочки: {integrity}</p>'
        f'<div class="grid">{"".join(kpis)}</div>'
        f'{gate}'
        '<h2>Задержка инференса (последние выборки)</h2>'
        f'<div class="card">{_latency_svg(load_latency_series(db_path))}</div>'
        '<h2>Статусы захвата</h2>'
        f'<div class="card"><table>{_status_rows(summary.get("capture_status_counts", {}))}</table></div>'
    )
    return _page(esc_title, body, now)


def _page(title: str, body: str, generated: str) -> str:
    return (
        '<!doctype html>\n<html lang="ru"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{title}</title><style>{_CSS}</style></head>"
        f"<body><main><h1>{title}</h1>{body}"
        f'<footer>Сформировано: {html.escape(generated)}</footer></main></body></html>'
    )
