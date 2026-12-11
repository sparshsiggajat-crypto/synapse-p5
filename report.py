from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from html import escape
from math import log10
from pathlib import Path
from statistics import median

from rules import KINDS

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
    "High": "High priority: unexplained large outbound transfer, deviation from expected work, or port scan >= 2x limit.",
    "Medium": "Medium priority: port scan activity above limit but below 2x limit. Review host activity during shift.",
    "Routine": "Routine: matches scheduled expected work in campus desk notes.",
}
STATUS_HELP = {
    "Deviation": "Deviation: this host did expected work, but something was different from the schedule.",
    "Unexplained": "Unexplained: activity did not match any expected work rule in desk notes.",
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
    parts = []
    if by_p["High"]:
        parts.append(f"{by_p['High']} High")
    if by_p["Medium"]:
        parts.append(f"{by_p['Medium']} Medium")
    if parts:
        return ", ".join(parts) + " need attention"
    if by_p["Routine"]:
        return "No High or Medium alerts — only routine scheduled work"
    if dismissed:
        return f"No open alerts — {len(dismissed)} dismissed item(s) archived"
    return "No alerts in this export"


def _badge(priority, with_tip=True):
    cls = f"badge-{priority.lower()}" if priority in PRIORITIES else "badge-medium"
    icon = PRIORITY_ICONS.get(priority, "•")
    tip_text = PRIORITY_TIPS.get(priority, "Alert priority level.")
    tip_html = (
        f'<span class="tip" tabindex="0" data-tip="{escape(tip_text)}" '
        f'aria-label="{escape(tip_text)}">?</span>'
        if with_tip
        else ""
    )
    return (
        f'<span class="badge-wrap">'
        f'<span class="badge {cls}"><span aria-hidden="true">{icon}</span> {escape(priority)}</span>'
        f"{tip_html}</span>"
    )


def _shift_handoff(export, active, dismissed):
    open_cases = [alert for alert in active if alert.priority in ("High", "Medium")]
    routine_cases = [alert for alert in active if alert.priority == "Routine"]

    if open_cases:
        open_items = "".join(
            f"<li>{_badge(alert.priority, with_tip=False)} <strong>{escape(alert.host)}</strong> "
            f"({escape(alert.kind)}, {escape(window(alert))} UTC) — {escape(alert.why or alert.reason)}</li>"
            for alert in open_cases
        )
        open_html = f'<ul class="handoff-list">{open_items}</ul>'
    else:
        open_html = '<p class="empty">No High or Medium alerts in this export.</p>'

    if dismissed:
        dismissed_items = "".join(
            f'<li><span class="badge badge-dismissed"><span aria-hidden="true">○</span> Dismissed</span> '
            f"<strong>{escape(alert.host)}</strong> ({escape(alert.kind)}, {escape(window(alert))} UTC) — "
            f"by <strong>{escape(str(note.get('analyst', 'Shift analyst')))}</strong> "
            f"({escape(str(note.get('timestamp', '')))}): {escape(str(note.get('reason', '')))}</li>"
            for alert, note in dismissed
        )
        dismissed_html = f'<ul class="handoff-list">{dismissed_items}</ul>'
    else:
        dismissed_html = '<p class="empty">No alerts dismissed in this handoff.</p>'

    if routine_cases:
        routine_items = "".join(
            f"<li>{_badge(alert.priority, with_tip=False)} <strong>{escape(alert.host)}</strong> — "
            f"{escape(alert.why or alert.reason)}</li>"
            for alert in routine_cases
        )
        routine_html = f'<ul class="handoff-list">{routine_items}</ul>'
    elif dismissed:
        routine_html = '<p class="empty">No open routine alerts remaining (see Dismissed items).</p>'
    else:
        routine_html = '<p class="empty">No routine scheduled alerts in this export.</p>'

    quality_html = (
        f'<p>Read <strong>{len(export.flows):,}</strong> of <strong>{export.records:,}</strong> '
        f'flow records across <strong>{export.sources:,}</strong> campus hosts; '
        f'<strong>{len(export.issues):,}</strong> row warning(s).</p>'
    )

    return (
        '<section id="handoff" class="section-panel handoff-panel">'
        '<div class="section-head"><h2>Shift handoff</h2>'
        '<span class="section-sub">One-page briefing for the incoming analyst</span></div>'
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
        '<div class="kpi-label"><span>Dismissed</span>'
        '<span class="badge badge-dismissed"><span aria-hidden="true">○</span> Closed</span></div>'
        f"<strong>{len(dismissed):,}</strong>"
        "</div>"
    )

    top_items = []
    for idx, alert in enumerate(active[:3], start=1):
        summary = alert.why or alert.reason
        top_items.append(
            f'<a class="top3-item" href="#alert-{idx}">'
            f"{_badge(alert.priority, with_tip=False)}"
            "<div>"
            f'<div class="top3-meta">{escape(alert.host)} · {escape(alert.kind)} · {escape(window(alert))} UTC</div>'
            f'<div class="top3-why">{escape(summary)}</div>'
            "</div>"
            f'<span class="top3-jump">Open card #{idx} →</span>'
            "</a>"
        )
    top_html = (
        f'<div class="top3-list">{"".join(top_items)}</div>'
        if top_items
        else '<p class="empty">No open alerts in this export.</p>'
    )
    return (
        '<section id="investigate" class="section-panel">'
        '<div class="section-head"><h2>1. Investigate first</h2>'
        '<span class="section-sub">Open counts by priority and top 3 items to open first</span></div>'
        f'<div class="kpi-grid">{"".join(kpi_cards)}</div>'
        f"{top_html}"
        "</section>"
    )


def _render_alert_card(alert, card_id, order_idx, note=None):
    is_dismissed = note is not None
    p_cls = f"priority-{alert.priority.lower()}" if alert.priority in PRIORITIES else "priority-medium"
    if is_dismissed:
        p_cls += " is-dismissed"
    matched = alert.matched_rule if alert.matched_rule else "None (no expected_work match)"
    lines = ", ".join(str(line) for line in alert.lines)
    why_text = alert.why or alert.reason
    helper_text = STATUS_HELP.get(alert.status, "")
    state = "dismissed" if is_dismissed else "open"
    open_attr = " open" if (not is_dismissed and alert.priority == "High") else ""
    priority_rank = PRIORITY_RANK.get(alert.priority, 99)
    epoch = int(alert.start.timestamp())
    search_blob = " ".join(
        [
            alert.priority,
            alert.kind,
            alert.status,
            alert.host,
            alert.reason,
            why_text,
            matched,
            lines,
            str(note.get("analyst", "")) if note else "",
            str(note.get("reason", "")) if note else "",
        ]
    ).lower()
    copy_text = f"{alert.priority} | {alert.host} | {window(alert)} UTC\n{why_text}\nEvidence CSV line(s): {lines}"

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
        f'<span class="chip">{escape(alert.status)}</span>'
        f'<span class="host-tag">{escape(alert.host)}</span>'
        f'<span class="time-tag">{escape(window(alert))} UTC</span>'
        "</summary>"
        '<div class="alert-body">'
        f'<p class="alert-why">{escape(why_text)}</p>'
        f'<p class="helper-note">{escape(helper_text)}</p>'
        f"{dismiss_banner}"
        '<div class="alert-actions">'
        f'<button type="button" class="btn copy-btn" data-copy="{escape(copy_text)}">Copy summary</button>'
        "</div>"
        '<details class="evidence-details">'
        f"<summary>Evidence ({len(alert.lines)} CSV line(s))</summary>"
        '<div class="evidence-body">'
        f"<div>Matched rule: {escape(matched)}</div>"
        f"<div>Detail: {escape(alert.reason)}</div>"
        f"<div>CSV line(s): {escape(lines)}</div>"
        "</div>"
        "</details>"
        "</div>"
        "</details>"
        "</article>"
    )


def _alert_cards(active, dismissed):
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
    controls = (
        '<div class="controls-bar" role="region" aria-label="Alert filters and sorting">'
        f'<div class="filter-group">{buttons_html}</div>'
        '<input id="alert-search" class="search-input" type="search" '
        'placeholder="Search host, IP, port, or line..." aria-label="Search alerts">'
        '<select id="alert-sort" class="sort-select" aria-label="Sort alerts">'
        '<option value="priority">Sort: Priority (High first)</option>'
        '<option value="time-desc">Sort: Time (newest first)</option>'
        '<option value="time-asc">Sort: Time (oldest first)</option>'
        "</select>"
        '<div class="bulk-group">'
        '<button type="button" class="btn" id="expand-all">Expand all</button>'
        '<button type="button" class="btn" id="collapse-all">Collapse all</button>'
        "</div>"
        "</div>"
    )

    cards = [_render_alert_card(alert, f"alert-{idx}", idx) for idx, alert in enumerate(active, start=1)]
    cards_html = "".join(cards)
    empty_cls = "empty" if not active else "empty is-hidden"
    return (
        '<section id="alerts" class="section-panel">'
        '<div class="section-head"><h2>2. Alert cards</h2>'
        '<span class="section-sub">High alerts open by default; Medium and Routine start collapsed</span></div>'
        f"{controls}"
        f'<div id="open-cards" class="cards-stack">{cards_html}</div>'
        f'<p id="open-empty" class="{empty_cls}">No open alerts match this filter.</p>'
        "</section>"
    )


def _dismissed_section(dismissed):
    cards = [
        _render_alert_card(alert, f"dismissed-{idx}", idx, note=note)
        for idx, (alert, note) in enumerate(dismissed, start=1)
    ]
    empty_cls = "empty" if not dismissed else "empty is-hidden"
    return (
        '<section id="dismissed" class="section-panel">'
        '<div class="section-head"><h2>Dismissed</h2>'
        f'<span class="section-sub">{len(dismissed):,} dismissed alert(s) retained with handoff notes</span></div>'
        f'<div id="dismissed-cards" class="cards-stack">{"".join(cards)}</div>'
        f'<p id="dismissed-empty" class="{empty_cls}">No dismissed alerts in this export.</p>'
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
            f'<line x1="{gx:.1f}" y1="18" x2="{gx:.1f}" y2="104" stroke="var(--svg-grid)" stroke-dasharray="3 3" />'
            f'<text x="{gx:.1f}" y="124" text-anchor="middle" fill="var(--muted)" font-size="11" font-family="monospace">{escape(label)}</text>'
        )

    bands = []
    for alert in host_alerts:
        if alert.end > alert.start:
            bx1 = x_pos(alert.start)
            bx2 = max(x_pos(alert.end), bx1 + 4)
            color = PRIORITY_COLORS.get(alert.priority, "#fbbf24")
            bands.append(
                f'<rect x="{bx1:.1f}" y="22" width="{bx2 - bx1:.1f}" height="78" '
                f'rx="4" fill="{color}" fill-opacity="0.14" stroke="{color}" stroke-opacity="0.4" />'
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
                f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="3.5" fill="var(--cyan)" fill-opacity="0.65">'
                f"<title>{tip}</title></circle>"
            )

    axis = f'<line x1="{left_pad}" y1="{baseline_y}" x2="{width - right_pad}" y2="{baseline_y}" stroke="var(--svg-axis)" />'
    aria = escape(f"Timeline of flows for {host}")
    return (
        f'<div class="timeline-scroll" role="region" tabindex="0" aria-label="{aria}">'
        f'<svg class="timeline-svg" viewBox="0 0 {width} {height}" role="img" aria-label="{aria}">'
        f'{"".join(grid)}{"".join(bands)}{axis}{"".join(normal_dots)}{"".join(alert_dots)}'
        "</svg></div>"
    )


def _host_timelines(export, alerts):
    by_host = defaultdict(list)
    for alert in alerts:
        if alert.priority in ("High", "Medium"):
            by_host[alert.host].append(alert)

    if not by_host:
        return (
            '<section id="timelines" class="section-panel">'
            '<div class="section-head"><h2>3. Host timeline</h2></div>'
            '<p class="empty">No open High or Medium alerts in this export.</p>'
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
            f'<div>{_badge(top_priority, with_tip=False)} <span class="host-tag">{escape(host)}</span></div>'
            f'<span class="meta-line">{len(host_flows):,} flow(s) in export · {alert_line_count:,} alert flow(s) highlighted</span>'
            "</div>"
            f"{svg}"
            '<div class="legend">'
            '<span><span class="legend-dot" style="background:var(--cyan)"></span>Other host flows</span>'
            f'<span><span class="legend-dot" style="background:{accent}"></span>Alert flows ({escape(top_priority)})</span>'
            "</div>"
            "</div>"
        )

    return (
        '<section id="timelines" class="section-panel">'
        '<div class="section-head"><h2>3. Host timeline</h2>'
        '<span class="section-sub">Daily UTC flow timelines for open High and Medium hosts (hover points for details)</span></div>'
        f'<div class="timeline-grid">{"".join(cards)}</div>'
        "</section>"
    )


def _unusual_section(export, alerts):
    if not alerts:
        return (
            '<section id="unusual" class="section-panel">'
            '<div class="section-head"><h2>4. Unusual for this host</h2></div>'
            '<p class="empty">No open alerts to compare in this export.</p>'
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
            f'<div>{_badge(alert.priority, with_tip=False)} <span class="host-tag">{escape(alert.host)}</span> '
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
        '<section id="unusual" class="section-panel">'
        '<div class="section-head"><h2>4. Unusual for this host</h2>'
        '<span class="section-sub">Alert activity compared with each host’s median bytes and usual ports</span></div>'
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
        '<section id="quality" class="section-panel">'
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
      if (activeFilter === "dismissed") {
        openEmpty.textContent = "Showing dismissed alerts below.";
      } else if (activeFilter !== "all" && !q) {
        openEmpty.textContent = "No " + activeFilter + " alerts in this export.";
      } else {
        openEmpty.textContent = "No open alerts match this filter.";
      }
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
    document.querySelectorAll(".alert-card:not(.is-hidden) .alert-details").forEach(function (d) {
      d.open = state;
    });
  }
  if (expandBtn) expandBtn.addEventListener("click", function () { setAllOpen(true); });
  if (collapseBtn) collapseBtn.addEventListener("click", function () { setAllOpen(false); });

  document.querySelectorAll(".copy-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var text = btn.dataset.copy || "";
      function done() {
        var orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(function () { btn.textContent = orig; }, 1400);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () {
          fallbackCopy(text, done);
        });
      } else {
        fallbackCopy(text, done);
      }
    });
  });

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
})();
</script>"""


def write_html(path, export, alerts, notes=None):
    active, dismissed = _partition_alerts(alerts, notes)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    verdict = _verdict(active, dismissed)
    style = Path(__file__).with_name("report.css").read_text(encoding="utf-8")
    sections = "\n".join(
        (
            _shift_handoff(export, active, dismissed),
            _investigate_first(active, dismissed),
            _alert_cards(active, dismissed),
            _dismissed_section(dismissed),
            _host_timelines(export, active),
            _unusual_section(export, active),
            _data_quality(export),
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
<header class="topbar">
<div class="inner topbar-row">
<div>
<div class="eyebrow">Campus SOC Shift Handoff</div>
<h1>Network Watch</h1>
<p class="verdict">{escape(verdict)}</p>
</div>
<div class="topbar-right">
<button type="button" id="theme-toggle" class="theme-toggle" aria-pressed="false">Light theme</button>
<p class="meta-line">Export: {escape(export.label)} · Generated: {escape(generated)}</p>
<p class="meta-line">Window: {escape(export.period)}</p>
</div>
</div>
</header>
<nav class="sticky-nav" aria-label="Report sections">
<div class="inner nav-links">
<a href="#handoff">Handoff</a>
<a href="#investigate">Investigate</a>
<a href="#alerts">Alerts</a>
<a href="#dismissed">Dismissed</a>
<a href="#timelines">Timelines</a>
<a href="#unusual">Unusual for this host</a>
<a href="#quality">Data quality</a>
</div>
</nav>
<main class="inner">
{sections}
</main>
{_INLINE_SCRIPT}
</body>
</html>
"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(page, encoding="utf-8")
