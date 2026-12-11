import argparse
from datetime import datetime, timedelta, timezone
from ipaddress import ip_network
from pathlib import Path
import random
import subprocess
import sys

from config import load as load_config
from flows import COLUMNS, read
from report import write_html
from rules import LARGE_UPLOAD, PORT_ACTIVITY, scan

ROOT = Path(__file__).resolve().parent
ROWS_PER_EXPORT = 2000
BASE_DATE = datetime(2026, 12, 17, 0, 0, 0, tzinfo=timezone.utc)
MIB = 1024 * 1024

SCENARIOS = {
    "backup_ok": {
        "description": "Scheduled evening backup matching all config.json rules",
        "expected": "Routine (Large outbound flow)",
        "xfail": False,
    },
    "backup_new_dest": {
        "description": "Evening backup sent to an unexpected external destination",
        "expected": "High, Deviation (dst differs)",
        "xfail": False,
    },
    "backup_wrong_time": {
        "description": "Evening backup running at 03:10 UTC outside 21:00-22:00 UTC",
        "expected": "High, Deviation (window differs)",
        "xfail": False,
    },
    "backup_wrong_size": {
        "description": "Evening backup sending 900 MiB above 300-600 MiB range",
        "expected": "High, Deviation (size differs)",
        "xfail": False,
    },
    "exfil": {
        "description": "Single 300 MiB outbound upload to an unknown external IP",
        "expected": "High, Unexplained",
        "xfail": False,
    },
    "slow_scan": {
        "description": "13 distinct TCP ports contacted over 4 hours by one host",
        "expected": "Medium, Port activity detected",
        "xfail": False,
    },
    "fast_scan": {
        "description": "20 distinct TCP ports contacted in 5 minutes by one host",
        "expected": "Medium, Port activity detected",
        "xfail": False,
    },
    "just_under": {
        "description": "11 distinct TCP ports contacted (below port_limit=12)",
        "expected": "No scan alert",
        "xfail": False,
    },
    "split_upload": {
        "description": "Ten 40 MiB uploads (400 MiB total) to one unknown IP",
        "expected": "Known gap: High Unexplained (per-flow limit misses split)",
        "xfail": True,
        "limit_note": "Individual flows under 100 MiB are not summed per destination yet, so ten 40 MiB uploads (400 MiB total) pass undetected.",
    },
    "messy": {
        "description": "Mixed UTC formats, bad port, negative bytes, wrong columns",
        "expected": "4+ row warnings, no crash",
        "xfail": False,
    },
    "clean": {
        "description": "Normal campus traffic only",
        "expected": "No High alerts",
        "xfail": False,
    },
}


def _backup_spec(cfg):
    if cfg.expected_work:
        return cfg.expected_work[0]
    return {
        "name": "Evening backup",
        "src": "10.42.8.17",
        "dst": "198.51.100.40",
        "protocol": "TCP",
        "port": 443,
        "window": "21:00-22:00 UTC",
        "min_mib": 300,
        "max_mib": 600,
    }


def _window_midpoint(window_spec):
    cleaned = window_spec.upper().replace("UTC", "").strip()
    start_s, end_s = cleaned.split("-", 1)
    sh, sm = (int(x) for x in start_s.strip().split(":"))
    eh, em = (int(x) for x in end_s.strip().split(":"))
    start_m = sh * 60 + sm
    end_m = eh * 60 + em
    mid_m = (start_m + end_m) // 2 if end_m >= start_m else ((start_m + end_m + 1440) // 2) % 1440
    return BASE_DATE + timedelta(minutes=mid_m)


def _format_row(stamp, src, dst, port, proto, size, duration, iso=False):
    ts = stamp.strftime("%Y-%m-%dT%H:%M:%SZ") if iso else stamp.strftime("%Y-%m-%d %H:%M:%S")
    return f"{ts},{src},{dst},{port},{proto},{size},{duration:.2f}"


def _background_rows(count, cfg, seed=42, excluded_hosts=()):
    rng = random.Random(seed)
    net = ip_network(cfg.campus_network)
    base_octets = str(net.network_address).split(".")
    prefix = f"{base_octets[0]}.{base_octets[1]}"
    internal_servers = [f"{prefix}.4.3", f"{prefix}.4.4"]
    external_servers = [f"203.0.113.{i}" for i in range(10, 60)]
    normal_ports = [(53, "UDP"), (123, "UDP"), (80, "TCP"), (443, "TCP"), (631, "TCP")]
    excluded = set(excluded_hosts)

    rows = []
    while len(rows) < count:
        src = f"{prefix}.{rng.randint(10, 29)}.{rng.randint(10, 90)}"
        if src in excluded:
            continue
        stamp = BASE_DATE + timedelta(seconds=rng.randint(0, 86399))
        port, proto = rng.choice(normal_ports)
        dst = rng.choice(internal_servers if port in (53, 123, 631) else external_servers)
        size = rng.randint(64, 48000)
        duration = round(rng.uniform(0.05, 18.0), 2)
        rows.append((stamp, _format_row(stamp, src, dst, port, proto, size, duration)))
    return rows


def generate_csv(name: str, out_path: Path, cfg_path: Path | None = None) -> Path:
    if name not in SCENARIOS:
        raise ValueError(f"unknown scenario: {name}")
    cfg = load_config(cfg_path)
    backup = _backup_spec(cfg)
    net = ip_network(cfg.campus_network)
    base_octets = str(net.network_address).split(".")
    prefix = f"{base_octets[0]}.{base_octets[1]}"

    excluded = {
        backup["src"],
        f"{prefix}.3.10",
        f"{prefix}.3.20",
        f"{prefix}.3.30",
        f"{prefix}.3.40",
        f"{prefix}.3.50",
    }

    injected = []
    raw_bad = []
    mid_time = _window_midpoint(backup.get("window", "21:00-22:00 UTC"))
    mid_mib = (float(backup.get("min_mib", 300)) + float(backup.get("max_mib", 600))) / 2.0

    if name == "backup_ok":
        injected.append((mid_time, _format_row(mid_time, backup["src"], backup["dst"], backup["port"], backup["protocol"], int(mid_mib * MIB), 120.0)))
    elif name == "backup_new_dest":
        injected.append((mid_time, _format_row(mid_time, backup["src"], "203.0.113.99", backup["port"], backup["protocol"], int(mid_mib * MIB), 120.0)))
    elif name == "backup_wrong_time":
        t = BASE_DATE.replace(hour=3, minute=10, second=0)
        injected.append((t, _format_row(t, backup["src"], backup["dst"], backup["port"], backup["protocol"], int(mid_mib * MIB), 120.0)))
    elif name == "backup_wrong_size":
        injected.append((mid_time, _format_row(mid_time, backup["src"], backup["dst"], backup["port"], backup["protocol"], 900 * MIB, 210.0)))
    elif name == "exfil":
        t = BASE_DATE.replace(hour=18, minute=30, second=0)
        injected.append((t, _format_row(t, f"{prefix}.3.40", "192.0.2.200", 443, "TCP", 300 * MIB, 95.0)))
    elif name == "slow_scan":
        start = BASE_DATE.replace(hour=9, minute=0, second=0)
        for i in range(13):
            t = start + timedelta(minutes=i * 20)
            injected.append((t, _format_row(t, f"{prefix}.3.10", f"{prefix}.4.20", 100 + i, "TCP", 96, 0.08)))
    elif name == "fast_scan":
        start = BASE_DATE.replace(hour=14, minute=0, second=0)
        for i in range(20):
            t = start + timedelta(seconds=i * 15)
            injected.append((t, _format_row(t, f"{prefix}.3.20", f"{prefix}.4.21", 200 + i, "TCP", 64, 0.04)))
    elif name == "just_under":
        start = BASE_DATE.replace(hour=11, minute=0, second=0)
        for i in range(11):
            t = start + timedelta(minutes=i * 5)
            injected.append((t, _format_row(t, f"{prefix}.3.30", f"{prefix}.4.22", 300 + i, "TCP", 64, 0.05)))
    elif name == "split_upload":
        start = BASE_DATE.replace(hour=16, minute=0, second=0)
        for i in range(10):
            t = start + timedelta(minutes=i * 2)
            injected.append((t, _format_row(t, f"{prefix}.3.50", "192.0.2.210", 443, "TCP", 40 * MIB, 12.0)))
    elif name == "messy":
        t1 = BASE_DATE.replace(hour=10, minute=5, second=0)
        injected.append((t1, _format_row(t1, f"{prefix}.3.15", "203.0.113.15", 443, "TCP", 1024, 0.5, iso=True)))
        raw_bad = [
            f"17/12/2026 03:00,{prefix}.3.16,203.0.113.16,443,TCP,512,0.20",
            f"2026-12-17 04:00:00,{prefix}.3.17,203.0.113.17,70000,TCP,512,0.20",
            f"2026-12-17 05:00:00,{prefix}.3.18,203.0.113.18,443,TCP,-50,0.20",
            f"2026-12-17 06:00:00,{prefix}.3.19,203.0.113.19,443,TCP",
        ]

    bg_count = ROWS_PER_EXPORT - len(injected) - len(raw_bad)
    all_valid = _background_rows(bg_count, cfg, seed=42, excluded_hosts=excluded) + injected
    all_valid.sort(key=lambda item: item[0])

    lines = [",".join(COLUMNS)] + [line for _, line in all_valid] + raw_bad
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def evaluate_scenario(name: str, csv_path: Path, cfg_path: Path | None = None):
    cfg = load_config(cfg_path)
    export = read(csv_path)
    alerts = scan(export, cfg)

    if name == "backup_ok":
        ok = len(alerts) == 1 and alerts[0].priority == "Routine" and alerts[0].status == "Routine"
        actual = f"{alerts[0].priority}, {alerts[0].status}" if alerts else "0 alerts"
    elif name in ("backup_new_dest", "backup_wrong_time", "backup_wrong_size"):
        ok = len(alerts) == 1 and alerts[0].priority == "High" and alerts[0].status == "Deviation"
        actual = f"{alerts[0].priority}, {alerts[0].status}" if alerts else "0 alerts"
    elif name == "exfil":
        ok = len(alerts) == 1 and alerts[0].priority == "High" and alerts[0].status == "Unexplained"
        actual = f"{alerts[0].priority}, {alerts[0].status}" if alerts else "0 alerts"
    elif name in ("slow_scan", "fast_scan"):
        port_alerts = [a for a in alerts if a.kind == PORT_ACTIVITY]
        ok = len(port_alerts) == 1
        actual = f"{port_alerts[0].priority}, {len(port_alerts[0].lines)} ports" if port_alerts else "0 scan alerts"
    elif name == "just_under":
        port_alerts = [a for a in alerts if a.kind == PORT_ACTIVITY]
        ok = len(port_alerts) == 0
        actual = "0 scan alerts" if ok else f"{len(port_alerts)} scan alert(s)"
    elif name == "split_upload":
        uploads = [a for a in alerts if a.kind == LARGE_UPLOAD]
        actual = f"{len(uploads)} alerts (each 40 MiB < 100 MiB)"
        return ("XFAIL" if not uploads else "PASS"), actual
    elif name == "messy":
        ok = len(export.issues) >= 4 and len(export.flows) == ROWS_PER_EXPORT - 4 and len(alerts) == 0
        actual = f"{len(export.issues)} warnings, {len(export.flows)} flows"
    elif name == "clean":
        high = [a for a in alerts if a.priority == "High"]
        ok = len(high) == 0 and len(alerts) == 0
        actual = f"{len(high)} High, {len(alerts)} total"
    else:
        raise ValueError(f"unknown scenario: {name}")

    return ("PASS" if ok else "FAIL"), actual


def run_watch_cli(name: str, csv_path: Path):
    out_html = ROOT / "out" / f"sim_{name}.html"
    cmd = [sys.executable, str(ROOT / "watch.py"), "--input", str(csv_path), "--out", str(out_html)]
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT))
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"watch.py failed with {proc.returncode}")
    print(proc.stdout.strip())


def _lab_badge(status):
    if status == "PASS":
        return '<span class="badge badge-routine"><span aria-hidden="true">✓</span> PASS</span>'
    if status == "XFAIL":
        return '<span class="badge badge-medium"><span aria-hidden="true">◆</span> KNOWN LIMIT</span>'
    return '<span class="badge badge-high"><span aria-hidden="true">▲</span> FAIL</span>'


def write_lab_html(results, targets):
    from html import escape

    style = (ROOT / "report.css").read_text(encoding="utf-8")
    total = len(results)
    passed = sum(1 for r in results if r["status"] == "PASS")
    known = sum(1 for r in results if r["status"] == "XFAIL")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    summary = f"{passed} of {total} scenarios behave as expected."
    if known:
        summary += f" {known} known limit."
    if failed:
        summary += f" {failed} failed."
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    known_items = [r for r in results if r["status"] == "XFAIL"]
    if known_items:
        known_html = (
            '<section class="panel known-limit-panel">'
            '<div class="panel-head"><h2>Known limit</h2>'
            '<span class="panel-sub">Documented detection boundaries</span></div>'
            '<ul class="handoff-list">'
            + "".join(
                f"<li><strong>{escape(r['name'])}</strong>: {escape(r['limit_note'])}</li>"
                for r in known_items
            )
            + "</ul></section>"
        )
    else:
        known_html = ""

    cards_html = []
    for r in results:
        if r["alerts"]:
            alert_items = "".join(
                f"<li><strong>[{escape(a.priority)}]</strong> {escape(a.why or a.reason)}</li>"
                for a in r["alerts"]
            )
            alerts_block = f'<ul class="lab-alerts">{alert_items}</ul>'
        else:
            alerts_block = '<p class="empty">No alerts generated for this scenario.</p>'

        cards_html.append(
            '<article class="lab-card">'
            '<div class="chart-head">'
            f"<h3>{escape(r['name'])}</h3>"
            f"{_lab_badge(r['status'])}"
            "</div>"
            f"<p class=\"meta-line\">Injected: {escape(r['description'])}</p>"
            f"<p><strong>Expected:</strong> {escape(r['expected'])}<br>"
            f"<strong>Actual:</strong> {escape(r['actual'])}</p>"
            f"{alerts_block}"
            '<div class="lab-foot">'
            f'<a class="btn" href="sim_{escape(r["name"])}.html">Open report</a>'
            "</div>"
            "</article>"
        )

    script = (
        "<script>(function(){var r=document.documentElement,b=document.getElementById('theme-toggle');"
        "function a(t){r.setAttribute('data-theme',t);if(b){b.textContent=t==='dark'?'Light theme':'Dark theme';}"
        "try{localStorage.setItem('nw-theme',t);}catch(e){}}"
        "try{var s=localStorage.getItem('nw-theme');if(s==='light'||s==='dark')a(s);}catch(e){}"
        "if(b)b.addEventListener('click',function(){a(r.getAttribute('data-theme')==='light'?'dark':'light');});})();</script>"
    )

    for target, main_href in targets:
        page = f"""<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Watch — Scenario Lab</title>
<style>{style}</style>
</head>
<body>
<div class="app-shell" style="display:block">
<main class="content" style="max-width:1160px;margin-inline:auto">
<header class="hero">
<div>
<div class="eyebrow">Network Watch · Verification Suite</div>
<h1>Scenario lab</h1>
<div class="status-banner">{escape(summary)}</div>
</div>
<div class="hero-meta">
<div class="top-actions">
<a class="btn" href="{escape(main_href)}">Main report</a>
<button type="button" id="theme-toggle" class="theme-toggle">Light theme</button>
</div>
<span>Generated: {escape(generated)}</span>
</div>
</header>
{known_html}
<section class="lab-grid">{"".join(cards_html)}</section>
</main>
</div>
{script}
</body>
</html>
"""
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(page, encoding="utf-8")


def run_all(cfg_path: Path | None = None, report: bool = False) -> int:
    cfg = load_config(cfg_path)
    rows = []
    lab_results = []
    failed = False
    for name, meta in SCENARIOS.items():
        csv_path = ROOT / "tests" / f"sim_{name}.csv"
        generate_csv(name, csv_path, cfg_path=cfg_path)
        export = read(csv_path)
        alerts = scan(export, cfg)
        status, actual = evaluate_scenario(name, csv_path, cfg_path=cfg_path)
        if status == "FAIL":
            failed = True
        rows.append((name, meta["expected"], actual, status))
        if report:
            write_html(ROOT / "out" / f"sim_{name}.html", export, alerts)
            write_html(ROOT / "docs" / f"sim_{name}.html", export, alerts)
            lab_results.append({
                "name": name,
                "description": meta["description"],
                "expected": meta["expected"],
                "actual": actual,
                "status": status,
                "alerts": alerts,
                "limit_note": meta.get("limit_note", meta["expected"]),
            })

    widths = [
        max(len("Scenario"), max(len(r[0]) for r in rows)),
        max(len("Expected"), max(len(r[1]) for r in rows)),
        max(len("Actual"), max(len(r[2]) for r in rows)),
        max(len("Result"), max(len(r[3]) for r in rows)),
    ]
    fmt = f"{{:<{widths[0]}}} | {{:<{widths[1]}}} | {{:<{widths[2]}}} | {{:<{widths[3]}}}"
    print(fmt.format("Scenario", "Expected", "Actual", "Result"))
    print("-+-".join("-" * w for w in widths))
    for row in rows:
        print(fmt.format(*row))

    if report:
        write_lab_html(
            lab_results,
            [(ROOT / "out" / "lab.html", "network.html"), (ROOT / "docs" / "lab.html", "index.html")],
        )
        print("Scenario lab: out/lab.html, docs/lab.html")
    return 1 if failed else 0


def main():
    parser = argparse.ArgumentParser(description="Simulate firewall flow scenarios.")
    parser.add_argument("--list", action="store_true", help="list available scenarios")
    parser.add_argument("--scenario", choices=sorted(SCENARIOS), help="scenario name to generate")
    parser.add_argument("--out", type=Path, help="output CSV path (default: tests/sim_<NAME>.csv)")
    parser.add_argument("--config", type=Path, default=ROOT / "config.json", help="config.json path")
    parser.add_argument("--run", action="store_true", help="run watch.py on the generated scenario")
    parser.add_argument("--all", action="store_true", help="run all scenarios and print summary table")
    parser.add_argument("--report", action="store_true", help="generate out/lab.html and docs/lab.html with --all")
    args = parser.parse_args()

    if args.list:
        for name, meta in SCENARIOS.items():
            print(f"{name:18} | {meta['description']} -> {meta['expected']}")
        return 0

    if args.all:
        return run_all(cfg_path=args.config, report=args.report)

    if not args.scenario:
        parser.error("choose --list, --all, or --scenario NAME")

    out_csv = args.out or (ROOT / "tests" / f"sim_{args.scenario}.csv")
    generate_csv(args.scenario, out_csv, cfg_path=args.config)
    print(f"Generated {ROWS_PER_EXPORT} rows: {out_csv}")
    if args.run:
        run_watch_cli(args.scenario, out_csv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
