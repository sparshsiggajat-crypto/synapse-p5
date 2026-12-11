from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, time, timedelta
from ipaddress import ip_address, ip_network

from config import load as load_config
from flows import internal

_DEFAULT_CONFIG = load_config()
MIB = 1024 * 1024
UPLOAD_LIMIT = _DEFAULT_CONFIG.upload_limit_mib * MIB
PORT_LIMIT = _DEFAULT_CONFIG.port_limit
SCAN_WINDOW_HOURS = _DEFAULT_CONFIG.scan_window_hours
EXPECTED_WORK = _DEFAULT_CONFIG.expected_work
PORT_ACTIVITY = "Port activity"
LARGE_UPLOAD = "Large outbound flow"
KINDS = (PORT_ACTIVITY, LARGE_UPLOAD)
PRIORITY_ORDER = {"High": 0, "Medium": 1, "Routine": 2}


@dataclass(frozen=True)
class Alert:
    kind: str
    host: str
    start: datetime
    end: datetime
    reason: str
    lines: tuple[int, ...]
    status: str = "Unexplained"
    matched_rule: str | None = None
    priority: str = "High"
    why: str = ""


def _format_duration(seconds):
    total_seconds = max(0, round(seconds))
    if total_seconds < 60:
        return f"{total_seconds}s"
    total_minutes = round(total_seconds / 60)
    hours, minutes = divmod(total_minutes, 60)
    if hours == 0:
        return f"{minutes}m"
    if minutes == 0:
        return f"{hours}h"
    return f"{hours}h {minutes}m"


def _format_rate(span_seconds, new_ports):
    if new_ports <= 0 or span_seconds <= 0:
        return "0"
    minutes_per_port = (span_seconds / 60) / new_ports
    if minutes_per_port >= 1:
        return f"{round(minutes_per_port)}"
    return f"{minutes_per_port:.1f}"


def is_large_outbound(flow, upload_limit=UPLOAD_LIMIT, campus=None):
    outbound = flow.outbound if campus is None else (internal(flow.src, campus) and not internal(flow.dst, campus))
    return outbound and flow.size >= upload_limit


def _parse_hhmm(value):
    hour, minute = value.strip().split(":")
    return time(int(hour), int(minute))


def _in_time_window(stamp, window_spec):
    cleaned = window_spec.upper().replace("UTC", "").strip()
    start_str, end_str = cleaned.split("-", 1)
    start_t = _parse_hhmm(start_str)
    end_t = _parse_hhmm(end_str)
    current = stamp.timetz().replace(tzinfo=None)
    if start_t <= end_t:
        return start_t <= current <= end_t
    return current >= start_t or current <= end_t


def _entry_differences(flow, entry):
    diffs = []
    expected_dst = str(ip_address(entry["dst"]))
    if flow.dst != expected_dst:
        diffs.append(f"dst (expected {expected_dst})")
    expected_proto = str(entry["protocol"]).upper()
    if flow.protocol != expected_proto:
        diffs.append(f"protocol (expected {expected_proto})")
    expected_port = int(entry["port"])
    if flow.port != expected_port:
        diffs.append(f"port (expected {expected_port})")
    window_spec = entry.get("window")
    if window_spec and not _in_time_window(flow.time, window_spec):
        diffs.append(f"window (expected {window_spec})")
    flow_mib = flow.size / MIB
    min_mib = entry.get("min_mib")
    max_mib = entry.get("max_mib")
    below_min = min_mib is not None and flow_mib < float(min_mib)
    above_max = max_mib is not None and flow_mib > float(max_mib)
    if below_min or above_max:
        if min_mib is not None and max_mib is not None:
            diffs.append(f"size (expected {min_mib}-{max_mib} MiB)")
        elif min_mib is not None:
            diffs.append(f"size (expected >= {min_mib} MiB)")
        else:
            diffs.append(f"size (expected <= {max_mib} MiB)")
    return diffs


def _classify_upload(flow, expected_work):
    candidates = []
    for entry in expected_work:
        if flow.src != str(ip_address(entry["src"])):
            continue
        diffs = _entry_differences(flow, entry)
        name = entry.get("name") or entry["src"]
        if not diffs:
            return "Routine", name, []
        candidates.append((len(diffs), name, diffs))
    if candidates:
        _, name, diffs = min(candidates, key=lambda item: item[0])
        return "Deviation", name, diffs
    return "Unexplained", None, []


def _rule_summary(expected_work):
    names = [entry.get("name") or entry["src"] for entry in expected_work if "src" in entry or "name" in entry]
    if names:
        return f"desk-notes expected work ({', '.join(names)})"
    return "desk-notes expected work"


def upload_alert(flow, expected_work=()):
    size_mib = f"{flow.size / MIB:.1f} MiB"
    base = f"{size_mib} to {flow.dst} on {flow.protocol}/{flow.port}"
    when = f"{flow.time:%Y-%m-%d at %H:%M:%S UTC}"
    status, matched_rule, diffs = _classify_upload(flow, expected_work)
    if status == "Routine":
        priority = "Routine"
        reason = f"{base} (matches {matched_rule})"
        why = (
            f"{flow.src} sent {size_mib} to {flow.dst} on {flow.protocol}/{flow.port} "
            f"on {when}, matching the '{matched_rule}' rule in desk notes."
        )
    elif status == "Deviation":
        priority = "High"
        diff_text = ", ".join(diffs)
        reason = f"{base} (differs from {matched_rule}: {diff_text})"
        why = (
            f"{flow.src} sent {size_mib} to {flow.dst} on {flow.protocol}/{flow.port} "
            f"on {when}, deviating from the '{matched_rule}' desk-notes rule on {diff_text}."
        )
    else:
        priority = "High"
        reason = base
        why = (
            f"{flow.src} sent {size_mib} to unknown destination {flow.dst} on {flow.protocol}/{flow.port} "
            f"on {when}, matching none of {_rule_summary(expected_work)}."
        )
    return Alert(
        LARGE_UPLOAD,
        flow.src,
        flow.time,
        flow.time,
        reason,
        (flow.line,),
        status=status,
        matched_rule=matched_rule,
        priority=priority,
        why=why,
    )


def _merged_port_windows(rows, window, port_limit):
    counts = defaultdict(int)
    spans = []
    left = 0
    for right, flow in enumerate(rows):
        counts[flow.port] += 1
        while flow.time - rows[left].time > window:
            old_port = rows[left].port
            counts[old_port] -= 1
            if counts[old_port] == 0:
                del counts[old_port]
            left += 1
        if len(counts) >= port_limit:
            if spans and (left <= spans[-1][1] or rows[left].time <= rows[spans[-1][1]].time):
                spans[-1] = (spans[-1][0], right)
            else:
                spans.append((left, right))
    return [rows[start : end + 1] for start, end in spans]


def port_alert(host, dst, rows, port_limit=PORT_LIMIT, scan_window_hours=SCAN_WINDOW_HOURS, expected_work=()):
    first_by_port = {}
    for row in rows:
        first_by_port.setdefault(row.port, row)
    witnesses = list(first_by_port.values())
    start, end = witnesses[0].time, witnesses[-1].time
    span_seconds = (end - start).total_seconds()
    duration = _format_duration(span_seconds)
    rate = _format_rate(span_seconds, len(witnesses) - 1)
    port_count = len(witnesses)
    priority = "High" if port_count >= 2 * port_limit else "Medium"
    reason = f"{port_count} distinct ports on {dst} over {duration}, one new port every ~{rate} min"
    if start == end:
        when = f"{start:%Y-%m-%d at %H:%M:%S UTC}"
    elif start.date() == end.date():
        when = f"{start:%Y-%m-%d from %H:%M:%S} to {end:%H:%M:%S UTC}"
    else:
        when = f"{start:%Y-%m-%d %H:%M:%S} to {end:%Y-%m-%d %H:%M:%S UTC}"
    why = (
        f"{host} contacted {port_count} distinct TCP ports on {dst} on {when} "
        f"(over {duration}, ~{rate} min apart), exceeding the {port_limit}-port scan rule "
        f"with no match in {_rule_summary(expected_work)}."
    )
    return Alert(
        PORT_ACTIVITY,
        host,
        start,
        end,
        reason,
        tuple(row.line for row in witnesses),
        priority=priority,
        why=why,
    )


def scan(export, cfg=None):
    cfg = load_config() if cfg is None else cfg
    upload_limit = cfg.upload_limit_mib * MIB
    port_limit = cfg.port_limit
    window = timedelta(hours=cfg.scan_window_hours)
    campus = ip_network(cfg.campus_network)
    groups = defaultdict(list)
    alerts = []
    for flow in export.flows:
        if is_large_outbound(flow, upload_limit=upload_limit, campus=campus):
            alerts.append(upload_alert(flow, cfg.expected_work))
        if flow.protocol == "TCP" and flow.port and internal(flow.src, campus):
            groups[(flow.src, flow.dst)].append(flow)
    for (host, dst), rows in groups.items():
        rows.sort(key=lambda row: (row.time, row.line))
        for span in _merged_port_windows(rows, window, port_limit):
            alerts.append(
                port_alert(
                    host,
                    dst,
                    span,
                    port_limit=port_limit,
                    scan_window_hours=cfg.scan_window_hours,
                    expected_work=cfg.expected_work,
                )
            )
    return sorted(
        alerts,
        key=lambda item: (PRIORITY_ORDER.get(item.priority, 99), item.start, item.host, item.kind),
    )


def select(alerts, *, kind=None, host=None):
    return [
        alert for alert in alerts
        if (kind is None or kind == alert.kind) and (host is None or host == alert.host)
    ]
