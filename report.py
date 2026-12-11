from collections import Counter, defaultdict
from datetime import timedelta
from html import escape
from math import log10
from pathlib import Path
from statistics import median

from rules import KINDS

PRIORITIES = ("High", "Medium", "Routine")
PRIORITY_COLORS = {
    "High": "#ff4d6d",
    "Medium": "#fbbf24",
    "Routine": "#34d399",
}


def window(alert):
    start = alert.start.strftime("%Y-%m-%d %H:%M:%S")
    if alert.start == alert.end:
        return start
    ending = "%H:%M:%S" if alert.start.date() == alert.end.date() else "%Y-%m-%d %H:%M:%S"
    return start + " to " + alert.end.strftime(ending)


def counts(alerts):
    by_kind = Counter(alert.kind for alert in alerts)
    return [(kind, by_kind[kind]) for kind in KINDS]


def priority_counts(alerts):
    by_priority = Counter(alert.priority for alert in alerts)
    return [(level, by_priority[level]) for level in PRIORITIES]


def _partition_alerts(alerts, notes):
    notes = notes or {}
    active = []
    dismissed = []
    for alert in alerts:
        matched = [notes[line] for line in alert.lines if line in notes]
        if matched:
            note = max(matched, key=lambda item: item.get("timestamp", ""))
            dismissed.append((alert, note))
        else:
            active.append(alert)
    return active, dismissed


def console(export, alerts, limit, notes=None):
    active, dismissed = _partition_alerts(alerts, notes)
    lines = [
        f"{export.label} | Read {len(export.flows):,} of {export.records:,} flow records",
        f"{export.sources:,} sources | {export.period}",
        f"{len(export.issues):,} row warnings | {len(active):,} open alerts | {len(dismissed):,} dismissed",
        " | ".join(f"{kind}: {count:,}" for kind, count in counts(active)),
    ]
    for alert in active[:limit]:
        lines.append(
            f"{alert.priority} | {window(alert)} | {alert.kind} | {alert.status} | {alert.host} | {alert.reason}"
        )
        if alert.why:
            lines.append(f"  Why: {alert.why}")
    if not active:
        lines.append("No open alerts in this selection.")
    elif len(active) > limit:
        lines.append(f"{len(active) - limit:,} more open alerts in the report.")
    if dismissed:
        lines.append(f"Dismissed ({len(dismissed):,}):")
        for alert, note in dismissed:
            analyst = note.get("analyst", "Shift analyst")
            reason = note.get("reason", "")
            ts = note.get("timestamp", "")
            lines.append(
                f"  [Dismissed] {alert.priority} | {window(alert)} | {alert.kind} | {alert.host} | "
                f"by {analyst} ({ts}): {reason}"
            )
    return "\n".join(lines)


def incident_summary(export, alerts, notes=None):
    active, dismissed = _partition_alerts(alerts, notes)
    by_p = dict(priority_counts(active))
    open_cases = [a for a in active if a.priority in ("High", "Medium")]
    routine_cases = [a for a in active if a.priority == "Routine"]

    lines = [
        f"Network Watch — Incident Summary ({export.label})",
        f"Period: {export.period}",
        (
            f"Coverage: {len(export.flows):,} of {export.records:,} flow records reviewed "
            f"across {export.sources:,} sources ({len(export.issues):,} row warnings)."
        ),
        (
            f"Alert posture: {by_p['High']} High, {by_p['Medium']} Medium, "
            f"{by_p['Routine']} Routine open | {len(dismissed)} dismissed."
        ),
        "",
        "Open cases for follow-up:",
    ]
    if open_cases:
        for alert in open_cases:
            csv_lines = ", ".join(str(line) for line in alert.lines)
            lines.append(
                f"- [{alert.priority}] {alert.host} ({alert.kind}, {window(alert)} UTC): "
                f"{alert.why or alert.reason} [CSV lines: {csv_lines}]"
            )
    else:
        lines.append("- None.")

    lines.append("")
    lines.append("Routine & dismissed items:")
    for alert, note in dismissed:
        lines.append(
            f"- [Dismissed] {alert.host} ({alert.kind}, {window(alert)} UTC) — "
            f"dismissed by {note.get('analyst', 'Shift analyst')} at {note.get('timestamp', '')}: "
            f"{note.get('reason', '')}"
        )
    for alert in routine_cases:
        lines.append(f"- [Routine] {alert.why or alert.reason}")
    if not dismissed and not routine_cases:
        lines.append("- None.")

    return "\n".join(lines)


def _format_bytes(num_bytes):
    value = float(num_bytes)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.0f} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GiB"


def _badge(priority):
    cls = f"badge-{priority.lower()}" if priority in PRIORITIES else "badge-medium"
    return f'<span class="badge {cls}">{escape(priority)}</span>'


def _shift_handoff(export, active, dismissed):
    open_cases = [alert for alert in active if alert.priority in ("High", "Medium")]
    routine_cases = [alert for alert in active if alert.priority == "Routine"]

    if open_cases:
        open_items = "".join(
            f"<li>{_badge(alert.priority)} <strong>{escape(alert.host)}</strong> "
            f"({escape(alert.kind)}, {escape(window(alert))} UTC) — {escape(alert.why or alert.reason)}</li>"
            for alert in open_cases
        )
        open_html = f'<ul class="handoff-list">{open_items}</ul>'
    else:
        open_html = '<p class="empty">No open High or Medium cases.</p>'

    if dismissed:
        dismissed_items = "".join(
            f'<li><span class="badge badge-dismissed">Dismissed</span> '
            f"<strong>{escape(alert.host)}</strong> ({escape(alert.kind)}, {escape(window(alert))} UTC) — "
            f"by <strong>{escape(str(note.get('analyst', 'Shift analyst')))}</strong> "
            f"({escape(str(note.get('timestamp', '')))}): {escape(str(note.get('reason', '')))}</li>"
            for alert, note in dismissed
        )
        dismissed_html = f'<ul class="handoff-list">{dismissed_items}</ul>'
    else:
        dismissed_html = '<p class="empty">No alerts dismissed yet.</p>'

    if routine_cases:
        routine_items = "".join(
            f"<li>{_badge(alert.priority)} <strong>{escape(alert.host)}</strong> — "
            f"{escape(alert.why or alert.reason)}</li>"
            for alert in routine_cases
        )
        routine_html = f'<ul class="handoff-list">{routine_items}</ul>'
    elif dismissed:
        routine_html = '<p class="empty">No open routine alerts remaining (confirmed/dismissed items listed beside).</p>'
    else:
        routine_html = '<p class="empty">No routine work alerts in this selection.</p>'

    quality_html = (
        f'<p>Read <strong>{len(export.flows):,}</strong> of <strong>{export.records:,}</strong> '
        f'flow records across <strong>{export.sources:,}</strong> campus sources; '
        f'<strong>{len(export.issues):,}</strong> row warning(s).</p>'
    )

    return (
        '<section class="section-panel handoff-panel">'
        '<div class="section-head"><h2>Shift handoff</h2>'
        '<span class="section-sub">Briefing for the incoming analyst</span></div>'
        '<div class="handoff-grid">'
        f'<div class="handoff-box"><h3>Open cases ({len(open_cases):,})</h3>{open_html}</div>'
        f'<div class="handoff-box"><h3>Dismissed items ({len(dismissed):,})</h3>{dismissed_html}</div>'
        f'<div class="handoff-box"><h3>Routine work confirmed ({len(routine_cases):,})</h3>{routine_html}</div>'
        f'<div class="handoff-box"><h3>Data quality note</h3>{quality_html}</div>'
        "</div>"
        "</section>"
    )


def _investigate_first(active, dismissed):
    kpi_cards = [
        (
            '<div class="kpi-card">'
            f'<div class="kpi-label"><span>{escape(level)} priority</span>{_badge(level)}</div>'
            f"<strong>{count:,}</strong>"
            "</div>"
        )
        for level, count in priority_counts(active)
    ]
    kpi_cards.append(
        '<div class="kpi-card">'
        '<div class="kpi-label"><span>Dismissed</span><span class="badge badge-dismissed">Closed</span></div>'
        f"<strong>{len(dismissed):,}</strong>"
        "</div>"
    )

    top_items = []
    for idx, alert in enumerate(active[:3], start=1):
        summary = alert.why or alert.reason
        top_items.append(
            f'<a class="top3-item" href="#alert-{idx}">'
            f"{_badge(alert.priority)}"
            "<div>"
            f'<div class="top3-meta">{escape(alert.host)} · {escape(alert.kind)} · {escape(window(alert))} UTC</div>'
            f'<div class="top3-why">{escape(summary)}</div>'
            "</div>"
            f'<span class="top3-jump">Card #{idx} →</span>'
            "</a>"
        )
    top_html = (
        f'<div class="top3-list">{"".join(top_items)}</div>'
        if top_items
        else '<p class="empty">No open alerts in this selection.</p>'
    )
    return (
        '<section class="section-panel">'
        '<div class="section-head"><h2>1. Investigate first</h2>'
        '<span class="section-sub">Open priority breakdown and top 3 findings</span></div>'
        f'<div class="kpi-grid">{"".join(kpi_cards)}</div>'
        f"{top_html}"
        "</section>"
    )


def _render_alert_card(alert, card_id, note=None):
    p_cls = f"priority-{alert.priority.lower()}" if alert.priority in PRIORITIES else "priority-medium"
    if note is not None:
        p_cls += " is-dismissed"
    matched = alert.matched_rule if alert.matched_rule else "None (no expected_work match)"
    lines = ", ".join(str(line) for line in alert.lines)
    why_text = alert.why or alert.reason
    dismiss_banner = ""
    extra_badge = ""
    if note is not None:
        extra_badge = '<span class="badge badge-dismissed">Dismissed</span>'
        dismiss_banner = (
            '<div class="dismiss-note">'
            f"Dismissed by <strong>{escape(str(note.get('analyst', 'Shift analyst')))}</strong> "
            f"at {escape(str(note.get('timestamp', '')))}: {escape(str(note.get('reason', '')))}"
            "</div>"
        )
    return (
        f'<article id="{escape(card_id)}" class="alert-card {p_cls}">'
        '<div class="alert-top">'
        f"{_badge(alert.priority)}"
        f"{extra_badge}"
        f'<span class="chip">{escape(alert.kind)}</span>'
        f'<span class="chip">{escape(alert.status)}</span>'
        f'<span class="host-tag">{escape(alert.host)}</span>'
        f'<span class="time-tag">{escape(window(alert))} UTC</span>'
        "</div>"
        f'<p class="alert-why">{escape(why_text)}</p>'
        f"{dismiss_banner}"
        "<details>"
        f"<summary>Evidence ({len(alert.lines)} CSV line(s))</summary>"
        '<div class="evidence-body">'
        f"<div>Matched rule: {escape(matched)}</div>"
        f"<div>Detail: {escape(alert.reason)}</div>"
        f"<div>CSV line(s): {escape(lines)}</div>"
        "</div>"
        "</details>"
        "</article>"
    )


def _alert_cards(active):
    if not active:
        return (
            '<section class="section-panel">'
            '<div class="section-head"><h2>2. Alert cards</h2></div>'
            '<p class="empty">No open alerts in this selection.</p>'
            "</section>"
        )
    cards = [_render_alert_card(alert, f"alert-{idx}") for idx, alert in enumerate(active, start=1)]
    return (
        '<section class="section-panel">'
        '<div class="section-head"><h2>2. Alert cards</h2>'
        f'<span class="section-sub">{len(active):,} open alert(s) sorted by priority then time</span></div>'
        f'<div class="cards-stack">{"".join(cards)}</div>'
        "</section>"
    )


def _dismissed_section(dismissed):
    if not dismissed:
        return (
            '<section class="section-panel">'
            '<div class="section-head"><h2>Dismissed</h2>'
            '<span class="section-sub">Alerts reviewed and dismissed with analyst notes</span></div>'
            '<p class="empty">No dismissed alerts in this selection.</p>'
            "</section>"
        )
    cards = [
        _render_alert_card(alert, f"dismissed-{idx}", note=note)
        for idx, (alert, note) in enumerate(dismissed, start=1)
    ]
    return (
        '<section class="section-panel">'
        '<div class="section-head"><h2>Dismissed</h2>'
        f'<span class="section-sub">{len(dismissed):,} dismissed alert(s) retained for audit</span></div>'
        f'<div class="cards-stack">{"".join(cards)}</div>'
        "</section>"
    )


def _timeline_bounds(export):
    if not export.flows:
        return None, None
    first = export.flows[0].time
    last = export.flows[-1].time
    if first.date() == last.date():
        start = first.replace(hour=0, minute=0, second=0, microsecond=0)
        return start, start + timedelta(hours=24)
    return first, last


def _host_svg(host, host_flows, host_alerts, start_dt, end_dt):
    width, height = 820, 140
    left_pad, right_pad = 44, 24
    plot_w = width - left_pad - right_pad
    baseline_y = 88
    span_sec = max((end_dt - start_dt).total_seconds(), 1.0)

    def x_pos(stamp):
        offset = (stamp - start_dt).total_seconds()
        ratio = min(max(offset / span_sec, 0.0), 1.0)
        return left_pad + ratio * plot_w

    alert_lines = {line for alert in host_alerts for line in alert.lines}
    top_priority = host_alerts[0].priority
    accent = PRIORITY_COLORS.get(top_priority, "#ff4d6d")

    grid = []
    for step in range(5):
        frac = step / 4
        gx = left_pad + frac * plot_w
        tick_dt = start_dt + timedelta(seconds=span_sec * frac)
        label = tick_dt.strftime("%H:%M") if step < 4 or start_dt.date() != end_dt.date() else "24:00"
        grid.append(
            f'<line x1="{gx:.1f}" y1="18" x2="{gx:.1f}" y2="104" stroke="#1e3250" stroke-dasharray="3 3" />'
            f'<text x="{gx:.1f}" y="124" text-anchor="middle" fill="#8ea5c0" font-size="11" font-family="monospace">{escape(label)}</text>'
        )

    bands = []
    for alert in host_alerts:
        if alert.end > alert.start:
            bx1 = x_pos(alert.start)
            bx2 = max(x_pos(alert.end), bx1 + 4)
            color = PRIORITY_COLORS.get(alert.priority, "#fbbf24")
            bands.append(
                f'<rect x="{bx1:.1f}" y="22" width="{bx2 - bx1:.1f}" height="78" '
                f'rx="4" fill="{color}" fill-opacity="0.12" stroke="{color}" stroke-opacity="0.35" />'
            )

    normal_dots = []
    alert_dots = []
    for flow in host_flows:
        cx = x_pos(flow.time)
        cy = max(28.0, baseline_y - min(log10(flow.size + 1), 9.0) * 6.0)
        tip = escape(
            f"{flow.time:%Y-%m-%d %H:%M:%S} UTC -> {flow.dst} "
            f"{flow.protocol}/{flow.port} ({_format_bytes(flow.size)}, line {flow.line})"
        )
        if flow.line in alert_lines:
            alert_dots.append(
                f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="9" fill="{accent}" fill-opacity="0.22" />'
                f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="5" fill="{accent}" stroke="#fff" stroke-width="1.2">'
                f"<title>{tip}</title></circle>"
            )
        else:
            normal_dots.append(
                f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="3.5" fill="#22d3ee" fill-opacity="0.6">'
                f"<title>{tip}</title></circle>"
            )

    axis = f'<line x1="{left_pad}" y1="{baseline_y}" x2="{width - right_pad}" y2="{baseline_y}" stroke="#2c4a6e" />'
    aria = escape(f"Timeline of flows for {host}")
    return (
        f'<svg class="timeline-svg" viewBox="0 0 {width} {height}" role="img" aria-label="{aria}">'
        f'{"".join(grid)}{"".join(bands)}{axis}{"".join(normal_dots)}{"".join(alert_dots)}'
        "</svg>"
    )


def _host_timelines(export, alerts):
    by_host = defaultdict(list)
    for alert in alerts:
        if alert.priority in ("High", "Medium"):
            by_host[alert.host].append(alert)

    if not by_host:
        return (
            '<section class="section-panel">'
            '<div class="section-head"><h2>3. Host timeline</h2></div>'
            '<p class="empty">No High or Medium priority hosts in this selection.</p>'
            "</section>"
        )

    flows_by_host = defaultdict(list)
    for flow in export.flows:
        if flow.src in by_host:
            flows_by_host[flow.src].append(flow)

    start_dt, end_dt = _timeline_bounds(export)
    cards = []
    for host, host_alerts in by_host.items():
        host_flows = flows_by_host[host]
        alert_line_count = len({line for alert in host_alerts for line in alert.lines})
        top_priority = host_alerts[0].priority
        accent = PRIORITY_COLORS.get(top_priority, "#ff4d6d")
        svg = _host_svg(host, host_flows, host_alerts, start_dt, end_dt) if start_dt else ""
        cards.append(
            '<div class="timeline-card">'
            '<div class="timeline-head">'
            f'<div>{_badge(top_priority)} <span class="host-tag">{escape(host)}</span></div>'
            f'<span class="meta-line">{len(host_flows):,} flow(s) in export · {alert_line_count:,} alert flow(s) highlighted</span>'
            "</div>"
            f"{svg}"
            '<div class="legend">'
            '<span><span class="legend-dot" style="background:#22d3ee"></span>Other host flows</span>'
            f'<span><span class="legend-dot" style="background:{accent}"></span>Alert flows ({escape(top_priority)})</span>'
            "</div>"
            "</div>"
        )

    return (
        '<section class="section-panel">'
        '<div class="section-head"><h2>3. Host timeline</h2>'
        '<span class="section-sub">Daily UTC flow timelines for High and Medium hosts (hover points for details)</span></div>'
        f'<div class="timeline-grid">{"".join(cards)}</div>'
        "</section>"
    )


def _unusual_section(export, alerts):
    if not alerts:
        return (
            '<section class="section-panel">'
            '<div class="section-head"><h2>4. Unusual for this host</h2></div>'
            '<p class="empty">No alerts in this selection.</p>'
            "</section>"
        )

    flows_by_host = defaultdict(list)
    alert_hosts = {alert.host for alert in alerts}
    for flow in export.flows:
        if flow.src in alert_hosts:
            flows_by_host[flow.src].append(flow)

    cards = []
    for alert in alerts:
        host_flows = flows_by_host[alert.host]
        alert_flows = [flow for flow in host_flows if flow.line in alert.lines]
        med_bytes = median(flow.size for flow in host_flows) if host_flows else 0
        port_counts = Counter(f"{flow.protocol}/{flow.port}" for flow in host_flows)
        usual_ports = ", ".join(f"{name} ({cnt}x)" for name, cnt in port_counts.most_common(5)) or "None"

        if len(host_flows) <= 1:
            baseline_note = "Only 1 flow recorded for this host in this export"
        else:
            baseline_note = f"{len(host_flows):,} total flows; {len(port_counts):,} distinct ports"

        if alert_flows and len(alert_flows) == 1:
            af = alert_flows[0]
            ratio = (af.size / med_bytes) if med_bytes > 0 else 0
            alert_desc = f"{_format_bytes(af.size)} on {af.protocol}/{af.port} to {af.dst}"
            if len(host_flows) > 1 and med_bytes > 0:
                alert_desc += f" ({ratio:.1f}x host median)"
        elif alert_flows:
            alert_med = median(flow.size for flow in alert_flows)
            alert_desc = (
                f"{len(alert_flows)} distinct ports ({_format_bytes(alert_med)} median probe size) "
                f"across {len(host_flows):,} host flows"
            )
        else:
            alert_desc = alert.reason

        cards.append(
            '<div class="unusual-card">'
            '<div class="timeline-head">'
            f'<div>{_badge(alert.priority)} <span class="host-tag">{escape(alert.host)}</span> '
            f'<span class="chip">{escape(alert.kind)}</span></div>'
            f'<span class="meta-line">{escape(baseline_note)}</span>'
            "</div>"
            '<div class="compare-cols">'
            '<div class="compare-box"><h3>Alert activity</h3>'
            f"<p>{escape(alert_desc)}</p></div>"
            '<div class="compare-box"><h3>Host baseline in export</h3>'
            f"<p>Median bytes: <strong>{escape(_format_bytes(med_bytes))}</strong><br>"
            f"Usual ports: {escape(usual_ports)}</p></div>"
            "</div>"
            "</div>"
        )

    return (
        '<section class="section-panel">'
        '<div class="section-head"><h2>4. Unusual for this host</h2>'
        '<span class="section-sub">Alert flow metrics compared against each host’s median bytes and usual ports</span></div>'
        f'<div class="unusual-grid">{"".join(cards)}</div>'
        "</section>"
    )


def _data_quality(export):
    loaded = len(export.flows)
    total = export.records
    dropped = max(0, total - loaded)
    pct = (loaded / total * 100.0) if total > 0 else 100.0

    if export.issues:
        items = "\n".join(
            f"<li>CSV line {line}: {escape(reason)}</li>"
            for line, reason in export.issues[:50]
        )
        extra = len(export.issues) - 50
        remainder = f'<p class="meta-line">{extra:,} additional warnings.</p>' if extra > 0 else ""
        warnings_html = f'<ul class="warnings-list">{items}</ul>{remainder}'
    else:
        warnings_html = '<p class="status-ok">0 row warnings — all flow records parsed cleanly.</p>'

    return (
        '<section class="section-panel">'
        '<div class="section-head"><h2>5. Data quality</h2>'
        f'<span class="section-sub">{escape(export.period)}</span></div>'
        '<div class="kpi-grid">'
        f'<div class="kpi-card"><div class="kpi-label"><span>Rows read</span></div><strong>{loaded:,} / {total:,}</strong></div>'
        f'<div class="kpi-card"><div class="kpi-label"><span>Parse rate</span></div><strong>{pct:.1f}%</strong></div>'
        f'<div class="kpi-card"><div class="kpi-label"><span>Dropped rows</span></div><strong>{dropped:,}</strong></div>'
        f'<div class="kpi-card"><div class="kpi-label"><span>Source hosts</span></div><strong>{export.sources:,}</strong></div>'
        "</div>"
        f'<div class="quality-bar" aria-hidden="true"><div class="quality-fill" style="width:{pct:.1f}%"></div></div>'
        f"{warnings_html}"
        "</section>"
    )


def write_html(path, export, alerts, notes=None):
    active, dismissed = _partition_alerts(alerts, notes)
    style = Path(__file__).with_name("report.css").read_text(encoding="utf-8")
    sections = "\n".join(
        (
            _shift_handoff(export, active, dismissed),
            _investigate_first(active, dismissed),
            _alert_cards(active),
            _dismissed_section(dismissed),
            _host_timelines(export, active),
            _unusual_section(export, active),
            _data_quality(export),
        )
    )
    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watch — {escape(export.label)}</title>
<style>{style}</style>
</head>
<body>
<header>
<div class="inner header-row">
<div>
<div class="eyebrow">Campus SOC Shift Handoff</div>
<h1>Network Watch</h1>
</div>
<p class="meta-line">{escape(export.label)} · {escape(export.period)}</p>
</div>
</header>
<main class="inner">
{sections}
</main>
</body>
</html>
"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page, encoding="utf-8")
