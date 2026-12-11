from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from html import escape
from math import log10
from pathlib import Path
from statistics import median

from rules import KINDS, PORT_ACTIVITY

PRIORITIES = ("High", "Medium", "Routine")
PRIORITY_RANK = {"High": 0, "Medium": 1, "Routine": 2}
PRIORITY_COLORS = {
    "High": "#ff4d6d",
    "Medium": "#fbbf24",
    "Routine": "#34d399",
}
PRIORITY_ICONS = {
    "High": "▲",
    "Medium": "◆",
    "Routine": "✓",
}
PRIORITY_TIPS = {
    "High": "High: unexplained large outbound transfer, deviation from expected work, or port scan >= 2x limit.",
    "Medium": "Medium: port scan activity above limit but below 2x limit. Review host activity during shift.",
    "Routine": "Routine: matches scheduled expected work in campus desk notes.",
}
STATUS_TIPS = {
    "Deviation": "Deviation: this host did expected work, but something (destination, window, or size) differed.",
    "Unexplained": "Unexplained: activity did not match any expected-work rule in campus desk notes.",
    "Routine": "Routine: matches scheduled work in campus desk notes.",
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
    by_p = dict(priority_counts(active))
    lines = [
        "=== Network Watch ===",
        f"Export: {export.label} | Read {len(export.flows):,} of {export.records:,} flow records ({export.sources:,} sources)",
        f"Window: {export.period} | Row warnings: {len(export.issues):,}",
        (
            f"Alerts by priority: High {by_p['High']:,} | Medium {by_p['Medium']:,} | "
            f"Routine {by_p['Routine']:,} | Dismissed {len(dismissed):,}"
        ),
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


def _verdict(active, dismissed):
    by_p = dict(priority_counts(active))
    attention = by_p["High"] + by_p["Medium"]
    if attention:
        noun = "alert needs" if attention == 1 else "alerts need"
        return f"{attention} {noun} attention ({by_p['High']} High, {by_p['Medium']} Medium)"
    if by_p["Routine"]:
        return "0 alerts need attention — only routine scheduled work"
    if dismissed:
        return f"0 open alerts — {len(dismissed)} dismissed item(s)"
    return "0 alerts — all traffic within normal thresholds"


def _tip(text):
    return (
        f'<span class="tip" tabindex="0" data-tip="{escape(text)}" '
        f'aria-label="{escape(text)}">?</span>'
    )


def _badge(priority, with_tip=True):
    cls = f"badge-{priority.lower()}" if priority in PRIORITIES else "badge-medium"
    icon = PRIORITY_ICONS.get(priority, "•")
    dot = '<span class="pulse-dot" aria-hidden="true"></span>' if priority == "High" else ""
    tip_html = _tip(PRIORITY_TIPS.get(priority, "Alert priority level.")) if with_tip else ""
    return (
        f'<span class="badge-wrap">'
        f'<span class="badge {cls}">{dot}<span aria-hidden="true">{icon}</span> {escape(priority)}</span>'
        f"{tip_html}</span>"
    )


def _status_chip(status):
    tip_text = STATUS_TIPS.get(status, "")
    tip_html = _tip(tip_text) if tip_text else ""
    return f'<span class="badge-wrap"><span class="chip">{escape(status)}</span>{tip_html}</span>'


def _route_label(alert, flow_by_line):
    dsts = []
    seen = set()
    for line in alert.lines:
        flow = flow_by_line.get(line)
        if flow and flow.dst not in seen:
            seen.add(flow.dst)
            dsts.append(flow.dst)
    if not dsts:
        return alert.host
    if len(dsts) == 1:
        return f"{alert.host} -> {dsts[0]}"
    return f"{alert.host} -> {dsts[0]} (+{len(dsts) - 1} more)"


def _sidebar():
    logo = (
        '<svg class="brand-mark" viewBox="0 0 36 36" aria-hidden="true">'
        '<rect x="2" y="2" width="32" height="32" rx="8" fill="none" stroke="var(--accent)" stroke-width="2" />'
        '<circle cx="18" cy="18" r="9" fill="none" stroke="var(--teal)" stroke-width="1.8" stroke-dasharray="4 3" />'
        '<circle cx="18" cy="18" r="3.5" fill="var(--accent)" />'
        "</svg>"
    )
    links = (
        ("#overview", "Overview"),
        ("#alerts", "Alerts"),
        ("#timelines", "Timelines"),
        ("#host-profile", "Host profile"),
        ("#handoff", "Handoff"),
        ("#data-quality", "Data quality"),
    )
    nav_html = "".join(f'<a href="{href}">{label}</a>' for href, label in links)
    return (
        '<aside class="sidebar" aria-label="Report navigation">'
        '<div class="brand">'
        f"{logo}"
        '<div><div class="brand-title">Network Watch</div>'
        '<div class="brand-sub">Campus SOC</div></div>'
        "</div>"
        f'<nav class="side-nav">{nav_html}</nav>'
        '<div class="sidebar-foot">'
        '<button type="button" id="theme-toggle" class="btn btn-full" aria-pressed="false">Light theme</button>'
        "</div>"
        "</aside>"
    )


def _kpi_row(export, active):
    by_p = dict(priority_counts(active))
    cards = [
        ("High", by_p["High"], "kpi-high", "Immediate review", _badge("High")),
        ("Medium", by_p["Medium"], "kpi-medium", "Shift follow-up", _badge("Medium")),
        ("Routine", by_p["Routine"], "kpi-routine", "Scheduled work", _badge("Routine")),
    ]
    html_cards = []
    for label, val, cls, sub, badge in cards:
        html_cards.append(
            f'<div class="kpi-card {cls}">'
            f'<div class="kpi-top"><span>{escape(label)}</span>{badge}</div>'
            f'<strong class="kpi-value" data-count="{val}">{val:,}</strong>'
            f'<span class="kpi-sub">{escape(sub)}</span>'
            "</div>"
        )
    loaded = len(export.flows)
    html_cards.append(
        '<div class="kpi-card kpi-rows">'
        '<div class="kpi-top"><span>Rows read</span><span class="chip">CSV</span></div>'
        f'<strong class="kpi-value" data-count="{loaded}">{loaded:,}</strong>'
        f'<span class="kpi-sub">of {export.records:,} total ({export.sources:,} sources)</span>'
        "</div>"
    )
    return f'<section class="kpi-grid" aria-label="Key metrics">{"".join(html_cards)}</section>'


def _investigate_first(active, flow_by_line):
    top = active[:3]
    if not top:
        body = '<p class="empty">No High, Medium, or Routine alerts in this export.</p>'
    else:
        cards = []
        for idx, alert in enumerate(top, start=1):
            route = _route_label(alert, flow_by_line)
            cards.append(
                '<article class="top3-card">'
                '<div class="chart-head">'
                f"{_badge(alert.priority, with_tip=False)}"
                f'<span class="time-tag">{escape(window(alert))} UTC</span>'
                "</div>"
                f'<div class="top3-route">{escape(route)} · {escape(alert.kind)}</div>'
                f'<p class="top3-why">{escape(alert.why or alert.reason)}</p>'
                f'<button type="button" class="btn view-evidence-btn" data-target="alert-{idx}">View evidence</button>'
                "</article>"
            )
        body = f'<div class="top3-grid">{"".join(cards)}</div>'
    return (
        '<section class="panel">'
        '<div class="panel-head"><h2>Investigate first</h2>'
        '<span class="panel-sub">Top 3 open alerts ranked by priority and time</span></div>'
        f"{body}"
        "</section>"
    )


def _render_alert_card(alert, card_id, order_idx, flow_by_line, note=None):
    is_dismissed = note is not None
    p_cls = f"priority-{alert.priority.lower()}" if alert.priority in PRIORITIES else "priority-medium"
    if is_dismissed:
        p_cls += " is-dismissed"
    matched = alert.matched_rule if alert.matched_rule else "None (no expected_work match)"
    lines = ", ".join(str(line) for line in alert.lines)
    why_text = alert.why or alert.reason
    route = _route_label(alert, flow_by_line)
    state = "dismissed" if is_dismissed else "open"
    open_attr = " open" if (not is_dismissed and alert.priority == "High") else ""
    priority_rank = PRIORITY_RANK.get(alert.priority, 99)
    epoch = int(alert.start.timestamp())
    search_blob = " ".join(
        [
            alert.priority,
            alert.kind,
            alert.status,
            route,
            alert.reason,
            why_text,
            matched,
            lines,
            str(note.get("analyst", "")) if note else "",
            str(note.get("reason", "")) if note else "",
        ]
    ).lower()
    copy_text = f"{alert.priority} | {route} | {window(alert)} UTC\n{why_text}\nEvidence CSV line(s): {lines}"
    line_chips = "".join(
        f'<button type="button" class="line-chip" data-copy="{line}">Line {line}</button>'
        for line in alert.lines
    )

    dismiss_banner = ""
    extra_badge = ""
    if is_dismissed:
        extra_badge = '<span class="badge badge-dismissed"><span aria-hidden="true">○</span> Dismissed</span>'
        dismiss_banner = (
            '<div class="dismiss-note">'
            f"Dismissed by <strong>{escape(str(note.get('analyst', 'Shift analyst')))}</strong> "
            f"at {escape(str(note.get('timestamp', '')))}: {escape(str(note.get('reason', '')))}"
            "</div>"
        )

    return (
        f'<article id="{escape(card_id)}" class="alert-card {p_cls}" '
        f'data-state="{state}" data-priority="{escape(alert.priority)}" '
        f'data-rank="{priority_rank}" data-time="{epoch}" data-order="{order_idx}" '
        f'data-search="{escape(search_blob)}">'
        f'<details class="alert-details"{open_attr}>'
        '<summary class="alert-summary">'
        f"{_badge(alert.priority)}"
        f"{extra_badge}"
        f'<span class="chip">{escape(alert.kind)}</span>'
        f"{_status_chip(alert.status)}"
        f'<span class="route-tag">{escape(route)}</span>'
        f'<span class="time-tag">{escape(window(alert))} UTC</span>'
        "</summary>"
        '<div class="alert-body">'
        f'<p class="alert-why">{escape(why_text)}</p>'
        f"{dismiss_banner}"
        '<div class="drawer">'
        f'<div class="drawer-row">Matched desk-notes rule: <strong>{escape(matched)}</strong></div>'
        f'<div class="drawer-row">Technical detail: {escape(alert.reason)}</div>'
        f'<div class="line-chips"><span class="meta-line">CSV lines (click to copy):</span>{line_chips}</div>'
        f'<div><button type="button" class="btn copy-btn" data-copy="{escape(copy_text)}">Copy summary</button></div>'
        "</div>"
        "</div>"
        "</details>"
        "</article>"
    )


def _alerts_section(active, dismissed, flow_by_line):
    by_p = dict(priority_counts(active))
    total_all = len(active) + len(dismissed)
    filter_buttons = [
        ("all", f"All ({total_all})"),
        ("High", f"High ({by_p['High']})"),
        ("Medium", f"Medium ({by_p['Medium']})"),
        ("Routine", f"Routine ({by_p['Routine']})"),
        ("dismissed", f"Dismissed ({len(dismissed)})"),
    ]
    buttons_html = "".join(
        f'<button type="button" class="btn filter-btn{" is-active" if key == "all" else ""}" '
        f'data-filter="{escape(key)}" aria-pressed="{"true" if key == "all" else "false"}">'
        f"{escape(label)}</button>"
        for key, label in filter_buttons
    )
    toolbar = (
        '<div class="toolbar" role="region" aria-label="Alert filters and sorting">'
        f'<div class="filter-group">{buttons_html}</div>'
        '<input id="alert-search" class="search-input" type="search" '
        'placeholder="Search host, IP, port, or line..." aria-label="Search alerts">'
        '<select id="alert-sort" class="sort-select" aria-label="Sort alerts">'
        '<option value="priority">Sort: Priority</option>'
        '<option value="time-desc">Sort: Time (newest)</option>'
        '<option value="time-asc">Sort: Time (oldest)</option>'
        "</select>"
        '<div class="bulk-group">'
        '<button type="button" class="btn" id="expand-all">Expand all</button>'
        '<button type="button" class="btn" id="collapse-all">Collapse all</button>'
        "</div>"
        "</div>"
    )

    open_cards = "".join(
        _render_alert_card(alert, f"alert-{idx}", idx, flow_by_line)
        for idx, alert in enumerate(active, start=1)
    )
    dismissed_cards = "".join(
        _render_alert_card(alert, f"dismissed-{idx}", idx, flow_by_line, note=note)
        for idx, (alert, note) in enumerate(dismissed, start=1)
    )
    open_empty_cls = "empty" if not active else "empty is-hidden"
    dis_empty_cls = "empty" if not dismissed else "empty is-hidden"

    return (
        '<section id="alerts" class="panel">'
        '<div class="panel-head"><h2>Alerts</h2>'
        '<span class="panel-sub">High alerts expand by default; click any card or line chip to inspect or copy</span></div>'
        f"{toolbar}"
        f'<div id="open-cards" class="cards-stack">{open_cards}</div>'
        f'<p id="open-empty" class="{open_empty_cls}">No open alerts in this export.</p>'
        '<h3 class="sub-heading">Dismissed</h3>'
        f'<div id="dismissed-cards" class="cards-stack">{dismissed_cards}</div>'
        f'<p id="dismissed-empty" class="{dis_empty_cls}">No dismissed alerts in this export.</p>'
        "</section>"
    )


def _activity_svg(export, active):
    width, height = 840, 180
    left_pad, right_pad, top_pad, bottom_pad = 46, 20, 22, 34
    plot_w = width - left_pad - right_pad
    plot_h = height - top_pad - bottom_pad
    hourly = Counter(flow.time.hour for flow in export.flows)
    max_count = max(hourly.values(), default=1)
    bar_slot = plot_w / 24.0
    bar_w = max(bar_slot - 6.0, 8.0)

    bars = []
    labels = []
    for hour in range(24):
        count = hourly[hour]
        bh = (count / max_count) * plot_h if max_count else 0.0
        bx = left_pad + hour * bar_slot + 3.0
        by = top_pad + plot_h - bh
        tip = escape(f"{hour:02d}:00-{hour:02d}:59 UTC: {count:,} flow(s)")
        bars.append(
            f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" '
            f'rx="3" fill="var(--accent)" fill-opacity="0.55"><title>{tip}</title></rect>'
        )
        if hour % 3 == 0:
            labels.append(
                f'<text x="{bx + bar_w / 2:.1f}" y="{height - 10}" text-anchor="middle" '
                f'fill="var(--muted)" font-size="11" font-family="monospace">{hour:02d}:00</text>'
            )

    markers = []
    for alert in active:
        hour_frac = alert.start.hour + alert.start.minute / 60.0 + alert.start.second / 3600.0
        mx = left_pad + (hour_frac / 24.0) * plot_w
        color = PRIORITY_COLORS.get(alert.priority, "#ff4d6d")
        tip = escape(f"{alert.priority} | {alert.host} | {window(alert)} UTC")
        markers.append(
            f'<line x1="{mx:.1f}" y1="{top_pad - 6}" x2="{mx:.1f}" y2="{top_pad + plot_h}" '
            f'stroke="{color}" stroke-width="2" stroke-dasharray="3 3" />'
            f'<circle cx="{mx:.1f}" cy="{top_pad - 6}" r="5" fill="{color}" stroke="#fff" stroke-width="1">'
            f"<title>{tip}</title></circle>"
        )

    axis = (
        f'<line x1="{left_pad}" y1="{top_pad + plot_h}" x2="{width - right_pad}" '
        f'y2="{top_pad + plot_h}" stroke="var(--chart-axis)" />'
        f'<text x="{left_pad - 6}" y="{top_pad + 8}" text-anchor="end" fill="var(--muted)" '
        f'font-size="10" font-family="monospace">{max_count:,}</text>'
    )
    return (
        '<div class="chart-card">'
        '<div class="chart-head"><h3>Activity across the day (flows per hour UTC)</h3>'
        '<span class="meta-line">Markers show open alert start times</span></div>'
        '<div class="chart-scroll" role="region" tabindex="0" aria-label="Hourly activity chart">'
        f'<svg class="chart-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Flows per hour across the day">'
        f'{axis}{"".join(bars)}{"".join(labels)}{"".join(markers)}'
        "</svg></div></div>"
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


def _host_timelines_svg(export, active):
    by_host = defaultdict(list)
    for alert in active:
        if alert.priority in ("High", "Medium"):
            by_host[alert.host].append(alert)
    if not by_host:
        return (
            '<div class="chart-card"><h3>Host timeline</h3>'
            '<p class="empty">No High or Medium hosts to display in this export.</p></div>'
        )

    flows_by_host = defaultdict(list)
    for flow in export.flows:
        if flow.src in by_host:
            flows_by_host[flow.src].append(flow)

    start_dt, end_dt = _timeline_bounds(export)
    span_sec = max((end_dt - start_dt).total_seconds(), 1.0)
    width = 840
    left_pad, right_pad = 128, 22
    plot_w = width - left_pad - right_pad
    row_h = 56
    top_pad = 26
    height = top_pad + len(by_host) * row_h + 28

    def x_pos(stamp):
        ratio = min(max((stamp - start_dt).total_seconds() / span_sec, 0.0), 1.0)
        return left_pad + ratio * plot_w

    grid = []
    for step in range(9):
        frac = step / 8
        gx = left_pad + frac * plot_w
        tick_dt = start_dt + timedelta(seconds=span_sec * frac)
        label = tick_dt.strftime("%H:%M") if step < 8 or start_dt.date() != end_dt.date() else "24:00"
        grid.append(
            f'<line x1="{gx:.1f}" y1="16" x2="{gx:.1f}" y2="{height - 26}" stroke="var(--chart-grid)" stroke-dasharray="3 3" />'
            f'<text x="{gx:.1f}" y="{height - 8}" text-anchor="middle" fill="var(--muted)" font-size="10.5" font-family="monospace">{escape(label)}</text>'
        )

    rows_svg = []
    for idx, (host, host_alerts) in enumerate(by_host.items()):
        cy_base = top_pad + idx * row_h + row_h / 2
        alert_lines = {line for a in host_alerts for line in a.lines}
        accent = PRIORITY_COLORS.get(host_alerts[0].priority, "#ff4d6d")
        rows_svg.append(
            f'<text x="12" y="{cy_base + 4:.1f}" fill="var(--text)" font-size="12" font-family="monospace">{escape(host)}</text>'
            f'<line x1="{left_pad}" y1="{cy_base:.1f}" x2="{width - right_pad}" y2="{cy_base:.1f}" stroke="var(--chart-axis)" />'
        )
        for alert in host_alerts:
            if alert.end > alert.start:
                x1, x2 = x_pos(alert.start), x_pos(alert.end)
                rows_svg.append(
                    f'<rect x="{x1:.1f}" y="{cy_base - 16:.1f}" width="{max(x2 - x1, 4):.1f}" height="32" '
                    f'rx="4" fill="{accent}" fill-opacity="0.14" stroke="{accent}" stroke-opacity="0.4" />'
                )
        for flow in flows_by_host[host]:
            cx = x_pos(flow.time)
            cy = cy_base - min(log10(flow.size + 1), 9.0) * 1.6
            tip = escape(
                f"{flow.time:%H:%M:%S} UTC -> {flow.dst}:{flow.port} "
                f"({flow.protocol}, {_format_bytes(flow.size)}, line {flow.line})"
            )
            if flow.line in alert_lines:
                rows_svg.append(
                    f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="8" fill="{accent}" fill-opacity="0.22" />'
                    f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="4.5" fill="{accent}" stroke="#fff" stroke-width="1">'
                    f"<title>{tip}</title></circle>"
                )
            else:
                rows_svg.append(
                    f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="3.2" fill="var(--accent)" fill-opacity="0.65">'
                    f"<title>{tip}</title></circle>"
                )

    return (
        '<div class="chart-card">'
        '<div class="chart-head"><h3>Host timeline (High &amp; Medium hosts across the day)</h3>'
        '<span class="meta-line">Hover any dot for time, destination, port, and size</span></div>'
        '<div class="chart-scroll" role="region" tabindex="0" aria-label="Host timeline chart">'
        f'<svg class="chart-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Host timelines">'
        f'{"".join(grid)}{"".join(rows_svg)}'
        "</svg></div>"
        '<div class="legend">'
        '<span><span class="legend-dot" style="background:var(--accent)"></span>Other host flows</span>'
        '<span><span class="legend-dot" style="background:var(--high)"></span>High alert flow</span>'
        '<span><span class="legend-dot" style="background:var(--medium)"></span>Medium alert flow</span>'
        "</div></div>"
    )


def _port_scan_svg(export, active):
    scans = [alert for alert in active if alert.kind == PORT_ACTIVITY]
    if not scans:
        return (
            '<div class="chart-card"><h3>Port-scan view</h3>'
            '<p class="empty">No open port-scan alerts in this export.</p></div>'
        )

    flow_by_line = {flow.line: flow for flow in export.flows}
    cards = []
    for alert in scans:
        scan_flows = [flow_by_line[line] for line in alert.lines if line in flow_by_line]
        if not scan_flows:
            continue
        width, height = 840, 175
        left_pad, right_pad, top_pad, bottom_pad = 58, 24, 20, 32
        plot_w = width - left_pad - right_pad
        plot_h = height - top_pad - bottom_pad
        t0, t1 = scan_flows[0].time, scan_flows[-1].time
        span = max((t1 - t0).total_seconds(), 1.0)
        ports = [f.port for f in scan_flows]
        p_min, p_max = min(ports), max(ports)
        p_span = max(p_max - p_min, 1)
        color = PRIORITY_COLORS.get(alert.priority, "#fbbf24")

        pts = []
        dots = []
        for idx, flow in enumerate(scan_flows):
            px = left_pad + ((flow.time - t0).total_seconds() / span) * plot_w
            py = top_pad + plot_h - ((flow.port - p_min) / p_span) * plot_h
            pts.append(f"{px:.1f},{py:.1f}")
            tip = escape(f"{flow.time:%H:%M:%S} UTC -> {flow.dst}:{flow.port} ({_format_bytes(flow.size)}, line {flow.line})")
            dots.append(
                f'<circle cx="{px:.1f}" cy="{py:.1f}" r="4.8" fill="{color}" stroke="#fff" stroke-width="1">'
                f"<title>{tip}</title></circle>"
            )
            if idx in (0, len(scan_flows) - 1) or idx % 3 == 0:
                dots.append(
                    f'<text x="{px:.1f}" y="{height - 10}" text-anchor="middle" fill="var(--muted)" '
                    f'font-size="10" font-family="monospace">{flow.time:%H:%M}</text>'
                )

        axes = (
            f'<line x1="{left_pad}" y1="{top_pad}" x2="{left_pad}" y2="{top_pad + plot_h}" stroke="var(--chart-axis)" />'
            f'<line x1="{left_pad}" y1="{top_pad + plot_h}" x2="{width - right_pad}" y2="{top_pad + plot_h}" stroke="var(--chart-axis)" />'
            f'<text x="{left_pad - 8}" y="{top_pad + 8}" text-anchor="end" fill="var(--muted)" font-size="10" font-family="monospace">{p_max}</text>'
            f'<text x="{left_pad - 8}" y="{top_pad + plot_h}" text-anchor="end" fill="var(--muted)" font-size="10" font-family="monospace">{p_min}</text>'
        )
        polyline = f'<polyline fill="none" stroke="{color}" stroke-width="1.8" stroke-dasharray="4 3" points="{" ".join(pts)}" />'
        dst = scan_flows[0].dst
        cards.append(
            '<div class="chart-card">'
            f'<div class="chart-head"><h3>Port-scan view: {escape(alert.host)} -&gt; {escape(dst)}</h3>'
            f'<span class="meta-line">{len(scan_flows)} distinct ports ({p_min}..{p_max})</span></div>'
            '<div class="chart-scroll" role="region" tabindex="0" aria-label="Ports contacted over time">'
            f'<svg class="chart-svg" viewBox="0 0 {width} {height}" role="img" aria-label="Ports contacted over time">'
            f'{axes}{polyline}{"".join(dots)}'
            "</svg></div></div>"
        )
    return "".join(cards)


def _charts_section(export, active):
    return (
        '<section id="timelines" class="panel">'
        '<div class="panel-head"><h2>Timelines &amp; activity</h2>'
        '<span class="panel-sub">Hourly flow volume, host timelines, and port-scan progression</span></div>'
        '<div class="charts-stack">'
        f"{_activity_svg(export, active)}"
        f"{_host_timelines_svg(export, active)}"
        f"{_port_scan_svg(export, active)}"
        "</div>"
        "</section>"
    )


def _unusual_section(export, active):
    if not active:
        return (
            '<section id="host-profile" class="panel">'
            '<div class="panel-head"><h2>Unusual for this host</h2></div>'
            '<p class="empty">No open alerts to profile in this export.</p>'
            "</section>"
        )

    flows_by_host = defaultdict(list)
    hosts = {alert.host for alert in active}
    for flow in export.flows:
        if flow.src in hosts:
            flows_by_host[flow.src].append(flow)

    cards = []
    for alert in active:
        host_flows = flows_by_host[alert.host]
        alert_flows = [flow for flow in host_flows if flow.line in alert.lines]
        baseline_flows = [flow for flow in host_flows if flow.line not in alert.lines]
        med_bytes = median(flow.size for flow in host_flows) if host_flows else 0
        alert_bytes = max((flow.size for flow in alert_flows), default=0)
        scale_max = max(med_bytes, alert_bytes, 1)
        med_pct = (med_bytes / scale_max) * 100.0
        alert_pct = (alert_bytes / scale_max) * 100.0

        usual_ports = Counter(f"{flow.protocol}/{flow.port}" for flow in baseline_flows)
        new_ports = Counter(f"{flow.protocol}/{flow.port}" for flow in alert_flows if f"{flow.protocol}/{flow.port}" not in usual_ports)
        usual_text = ", ".join(f"{p} ({c}x)" for p, c in usual_ports.most_common(5)) or "No baseline flows in export"
        new_text = ", ".join(list(new_ports)[:8]) + ("..." if len(new_ports) > 8 else "") if new_ports else "None"

        cards.append(
            '<div class="unusual-card">'
            '<div class="chart-head">'
            f'<div>{_badge(alert.priority, with_tip=False)} <span class="route-tag">{escape(alert.host)}</span> '
            f'<span class="chip">{escape(alert.kind)}</span></div>'
            f'<span class="meta-line">{len(host_flows):,} total flow(s) in export</span>'
            "</div>"
            '<div class="compare-cols">'
            '<div class="compare-box"><h4>Bytes: Alert vs. Host median</h4>'
            f'<div class="meta-line">Alert max: {escape(_format_bytes(alert_bytes))}</div>'
            f'<div class="bar-track"><div class="bar-fill bar-fill-alert" style="width:{alert_pct:.1f}%"></div></div>'
            f'<div class="meta-line">Host median: {escape(_format_bytes(med_bytes))}</div>'
            f'<div class="bar-track"><div class="bar-fill" style="width:{med_pct:.1f}%"></div></div>'
            "</div>"
            '<div class="compare-box"><h4>Usual vs. New ports</h4>'
            f"<p><strong>Usual:</strong> {escape(usual_text)}<br>"
            f"<strong>New in alert:</strong> {escape(new_text)}</p>"
            "</div>"
            "</div>"
            "</div>"
        )

    return (
        '<section id="host-profile" class="panel">'
        '<div class="panel-head"><h2>Unusual for this host</h2>'
        '<span class="panel-sub">Alert flow size vs. host median bytes and usual vs. new ports</span></div>'
        f'<div class="unusual-grid">{"".join(cards)}</div>'
        "</section>"
    )


def _shift_handoff(export, active, dismissed):
    open_cases = [alert for alert in active if alert.priority in ("High", "Medium")]
    routine_cases = [alert for alert in active if alert.priority == "Routine"]

    if open_cases:
        open_html = '<ul class="handoff-list">' + "".join(
            f"<li>{_badge(a.priority, with_tip=False)} <strong>{escape(a.host)}</strong> "
            f"({escape(window(a))} UTC) — {escape(a.why or a.reason)}</li>"
            for a in open_cases
        ) + "</ul>"
    else:
        open_html = '<p class="empty">No open High or Medium cases.</p>'

    if dismissed:
        dismissed_html = '<ul class="handoff-list">' + "".join(
            f'<li><span class="badge badge-dismissed">○ Dismissed</span> <strong>{escape(a.host)}</strong> — '
            f"by <strong>{escape(str(note.get('analyst', 'Shift analyst')))}</strong> "
            f"({escape(str(note.get('timestamp', '')))}): {escape(str(note.get('reason', '')))}</li>"
            for a, note in dismissed
        ) + "</ul>"
    else:
        dismissed_html = '<p class="empty">No dismissed items in this handoff.</p>'

    if routine_cases:
        routine_html = '<ul class="handoff-list">' + "".join(
            f"<li>{_badge(a.priority, with_tip=False)} <strong>{escape(a.host)}</strong> — {escape(a.why or a.reason)}</li>"
            for a in routine_cases
        ) + "</ul>"
    elif dismissed:
        routine_html = '<p class="empty">No open routine alerts remaining (see Dismissed).</p>'
    else:
        routine_html = '<p class="empty">No routine work alerts in this export.</p>'

    quality_html = (
        f'<p>Read <strong>{len(export.flows):,}</strong> of <strong>{export.records:,}</strong> '
        f'flow records across <strong>{export.sources:,}</strong> campus hosts; '
        f'<strong>{len(export.issues):,}</strong> row warning(s).</p>'
    )

    handoff_plain = incident_summary(export, active + [a for a, _ in dismissed], notes={
        line: note for a, note in dismissed for line in a.lines
    })

    return (
        '<section id="handoff" class="panel">'
        '<div class="panel-head">'
        '<div><h2>Shift handoff</h2><span class="panel-sub">Printable one-page summary for the incoming shift</span></div>'
        f'<button type="button" id="copy-handoff" class="btn copy-btn" data-copy="{escape(handoff_plain)}">Copy handoff text</button>'
        "</div>"
        '<div class="handoff-grid">'
        f'<div class="handoff-box"><h3>Open cases ({len(open_cases):,})</h3>{open_html}</div>'
        f'<div class="handoff-box"><h3>Dismissed ({len(dismissed):,})</h3>{dismissed_html}</div>'
        f'<div class="handoff-box"><h3>Routine confirmed ({len(routine_cases):,})</h3>{routine_html}</div>'
        f'<div class="handoff-box"><h3>Data quality</h3>{quality_html}</div>'
        "</div>"
        "</section>"
    )


def _footer_quality(export):
    loaded = len(export.flows)
    total = export.records
    dropped = max(0, total - loaded)
    pct = (loaded / total * 100.0) if total > 0 else 100.0
    if export.issues:
        items = "\n".join(f"<li>CSV line {line}: {escape(reason)}</li>" for line, reason in export.issues[:50])
        extra = len(export.issues) - 50
        remainder = f'<p class="meta-line">{extra:,} additional warnings.</p>' if extra > 0 else ""
        warnings_html = f'<ul class="warnings-list">{items}</ul>{remainder}'
    else:
        warnings_html = '<p class="status-ok">0 row warnings — all flow records parsed cleanly.</p>'

    return (
        '<footer id="data-quality" class="footer-panel">'
        '<div class="panel-head"><h2>Data quality</h2>'
        f'<span class="panel-sub">{escape(export.period)}</span></div>'
        '<div class="quality-stats">'
        f'<span>Rows read: <strong>{loaded:,} / {total:,}</strong></span>'
        f'<span>Parse rate: <strong>{pct:.1f}%</strong></span>'
        f'<span>Dropped: <strong>{dropped:,}</strong></span>'
        f'<span>Sources: <strong>{export.sources:,}</strong></span>'
        "</div>"
        f'<div class="bar-track" aria-hidden="true"><div class="bar-fill" style="width:{pct:.1f}%"></div></div>'
        f"{warnings_html}"
        "</footer>"
    )


_INLINE_SCRIPT = """<script>
(function () {
  var root = document.documentElement;
  var themeBtn = document.getElementById("theme-toggle");
  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    if (themeBtn) {
      themeBtn.textContent = theme === "dark" ? "Light theme" : "Dark theme";
      themeBtn.setAttribute("aria-pressed", String(theme === "light"));
    }
    try { localStorage.setItem("nw-theme", theme); } catch (e) {}
  }
  try {
    var saved = localStorage.getItem("nw-theme");
    if (saved === "light" || saved === "dark") applyTheme(saved);
  } catch (e) {}
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      applyTheme(root.getAttribute("data-theme") === "light" ? "dark" : "light");
    });
  }

  var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reducedMotion) {
    document.querySelectorAll(".kpi-value[data-count]").forEach(function (el) {
      var target = Number(el.dataset.count || 0);
      if (!target || target <= 0) return;
      var start = performance.now();
      var dur = 420;
      function tick(now) {
        var p = Math.min((now - start) / dur, 1);
        el.textContent = Math.round(target * p).toLocaleString();
        if (p < 1) requestAnimationFrame(tick);
      }
      requestAnimationFrame(tick);
    });
  }

  var activeFilter = "all";
  var searchInput = document.getElementById("alert-search");
  var sortSelect = document.getElementById("alert-sort");
  var filterBtns = document.querySelectorAll(".filter-btn");
  var openContainer = document.getElementById("open-cards");
  var dismissedContainer = document.getElementById("dismissed-cards");
  var openEmpty = document.getElementById("open-empty");
  var dismissedEmpty = document.getElementById("dismissed-empty");

  function sortContainer(container, mode) {
    if (!container) return;
    var items = Array.prototype.slice.call(container.querySelectorAll(".alert-card"));
    items.sort(function (a, b) {
      if (mode === "time-desc") return Number(b.dataset.time) - Number(a.dataset.time);
      if (mode === "time-asc") return Number(a.dataset.time) - Number(b.dataset.time);
      var r = Number(a.dataset.rank) - Number(b.dataset.rank);
      return r !== 0 ? r : Number(a.dataset.order) - Number(b.dataset.order);
    });
    items.forEach(function (el) { container.appendChild(el); });
  }

  function updateVisibility() {
    var q = (searchInput ? searchInput.value : "").trim().toLowerCase();
    var openCount = 0;
    var dismissedCount = 0;
    document.querySelectorAll(".alert-card").forEach(function (card) {
      var st = card.dataset.state;
      var pr = card.dataset.priority;
      var matchesFilter =
        activeFilter === "all" ||
        (activeFilter === "dismissed" && st === "dismissed") ||
        (st === "open" && pr === activeFilter);
      var matchesQuery = !q || (card.dataset.search || "").indexOf(q) !== -1;
      var show = matchesFilter && matchesQuery;
      card.classList.toggle("is-hidden", !show);
      if (show) {
        if (st === "open") openCount += 1;
        else dismissedCount += 1;
      }
    });
    if (openEmpty) {
      if (activeFilter === "dismissed") openEmpty.textContent = "Showing dismissed alerts below.";
      else if (activeFilter !== "all" && !q) openEmpty.textContent = "No " + activeFilter + " alerts in this export.";
      else openEmpty.textContent = "No open alerts match this filter.";
      openEmpty.classList.toggle("is-hidden", openCount > 0);
    }
    if (dismissedEmpty) {
      dismissedEmpty.textContent = q ? "No dismissed alerts match this search." : "No dismissed alerts in this export.";
      dismissedEmpty.classList.toggle("is-hidden", dismissedCount > 0 || (activeFilter !== "all" && activeFilter !== "dismissed"));
    }
  }

  filterBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      activeFilter = btn.dataset.filter || "all";
      filterBtns.forEach(function (b) {
        var on = b === btn;
        b.classList.toggle("is-active", on);
        b.setAttribute("aria-pressed", String(on));
      });
      updateVisibility();
    });
  });

  if (searchInput) searchInput.addEventListener("input", updateVisibility);
  if (sortSelect) {
    sortSelect.addEventListener("change", function () {
      sortContainer(openContainer, sortSelect.value);
      sortContainer(dismissedContainer, sortSelect.value);
    });
  }

  var expandBtn = document.getElementById("expand-all");
  var collapseBtn = document.getElementById("collapse-all");
  function setAllOpen(state) {
    document.querySelectorAll(".alert-card:not(.is-hidden) .alert-details").forEach(function (d) { d.open = state; });
  }
  if (expandBtn) expandBtn.addEventListener("click", function () { setAllOpen(true); });
  if (collapseBtn) collapseBtn.addEventListener("click", function () { setAllOpen(false); });

  document.querySelectorAll(".view-evidence-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = document.getElementById(btn.dataset.target || "");
      if (!target) return;
      var det = target.querySelector(".alert-details");
      if (det) det.open = true;
      target.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "center" });
    });
  });

  function copyString(text, btn) {
    function done() {
      var orig = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(function () { btn.textContent = orig; }, 1300);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, cb) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (e) {}
    document.body.removeChild(ta);
    cb();
  }

  document.querySelectorAll(".copy-btn, .line-chip").forEach(function (btn) {
    btn.addEventListener("click", function () { copyString(btn.dataset.copy || "", btn); });
  });
})();
</script>"""


def write_html(path, export, alerts, notes=None):
    active, dismissed = _partition_alerts(alerts, notes)
    flow_by_line = {flow.line: flow for flow in export.flows}
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    verdict = _verdict(active, dismissed)
    style = Path(__file__).with_name("report.css").read_text(encoding="utf-8")

    body_sections = "\n".join(
        (
            (
                '<header id="overview" class="hero">'
                '<div>'
                '<div class="eyebrow">Security Operations Center · Shift Review</div>'
                '<h1>Network Watch</h1>'
                f'<div class="status-banner">{escape(verdict)}</div>'
                "</div>"
                '<div class="hero-meta">'
                '<div class="top-actions">'
                '<a class="btn" href="lab.html">Scenario lab</a>'
                "</div>"
                f'<span>Export: {escape(export.label)}</span>'
                f'<span>Generated: {escape(generated)}</span>'
                f'<span>Window: {escape(export.period)}</span>'
                "</div>"
                "</header>"
            ),
            _kpi_row(export, active),
            _investigate_first(active, flow_by_line),
            _alerts_section(active, dismissed, flow_by_line),
            _charts_section(export, active),
            _unusual_section(export, active),
            _shift_handoff(export, active, dismissed),
            _footer_quality(export),
        )
    )

    page = f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watch — {escape(export.label)}</title>
<style>{style}</style>
</head>
<body>
<div class="app-shell">
{_sidebar()}
<main class="content">
{body_sections}
</main>
</div>
{_INLINE_SCRIPT}
</body>
</html>
"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page, encoding="utf-8")
