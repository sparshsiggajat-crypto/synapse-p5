from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import Config, load as load_config
from flows import read
from notes import dismiss as save_dismissal, load as load_notes
from report import incident_summary, write_html
from rules import LARGE_UPLOAD, PORT_ACTIVITY, scan
from simulate import SCENARIOS, evaluate_scenario, generate_csv


def test_backup_new_dest():
    cfg = load_config(ROOT / "config.json")
    export = read(TESTS_DIR / "backup_new_dest.csv")
    alerts = scan(export, cfg)
    assert len(alerts) == 1, f"expected 1 alert, got {alerts}"
    alert = alerts[0]
    assert alert.kind == LARGE_UPLOAD
    assert alert.host == "10.42.8.17"
    assert alert.status == "Deviation"
    assert alert.priority == "High"
    assert alert.matched_rule == "Evening backup"
    assert "dst" in alert.reason
    assert "Evening backup" in alert.why


def test_fast_and_slow_scans():
    cfg = load_config(ROOT / "config.json")
    export = read(TESTS_DIR / "scans.csv")
    alerts = [a for a in scan(export, cfg) if a.kind == PORT_ACTIVITY]
    assert len(alerts) == 2, f"expected 2 scan alerts, got {alerts}"
    by_host = {a.host: a for a in alerts}
    assert set(by_host) == {"10.42.3.10", "10.42.3.20"}

    fast = by_host["10.42.3.10"]
    assert fast.priority == "Medium"
    assert len(fast.lines) == 14
    assert "14 distinct ports on 10.42.4.20" in fast.reason

    slow = by_host["10.42.3.20"]
    assert slow.priority == "Medium"
    assert len(slow.lines) == 13
    assert "13 distinct ports on 10.42.4.21 over 4h" in slow.reason


def test_messy_csv_logs_warnings_without_crashing():
    cfg = load_config(ROOT / "config.json")
    export = read(TESTS_DIR / "messy.csv")
    assert export.records == 6
    assert len(export.flows) == 2
    assert [line for line, _ in export.issues] == [4, 5, 6, 7]
    reasons = " | ".join(reason for _, reason in export.issues)
    assert "timestamp" in reasons
    assert "0–65535" in reasons
    assert "nonnegative" in reasons
    assert "column count" in reasons
    assert scan(export, cfg) == []


def test_clean_csv_has_no_high_alerts():
    cfg = load_config(ROOT / "config.json")
    export = read(TESTS_DIR / "clean.csv")
    alerts = scan(export, cfg)
    assert all(a.priority != "High" for a in alerts), f"unexpected High alert: {alerts}"
    assert len(alerts) == 1
    assert alerts[0].priority == "Routine"
    assert alerts[0].status == "Routine"


def test_config_defaults_and_dismissal_handoff():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        missing_cfg = load_config(tmp_dir / "missing.json")
        assert missing_cfg == Config()

        notes_path = tmp_dir / "notes.json"
        save_dismissal(5, "Verified scheduled job", analyst="Tanya", path=notes_path)
        notes = load_notes(notes_path)
        assert 5 in notes and notes[5]["analyst"] == "Tanya"

        cfg = load_config(ROOT / "config.json")
        export = read(TESTS_DIR / "clean.csv")
        alerts = scan(export, cfg)
        out_html = tmp_dir / "report.html"
        write_html(out_html, export, alerts, notes=notes)
        html_text = out_html.read_text(encoding="utf-8")
        assert "Shift handoff" in html_text
        assert "Dismissed" in html_text
        assert "Verified scheduled job" in html_text
        summary = incident_summary(export, alerts, notes=notes)
        assert "Open cases for follow-up:" in summary
        assert "Verified scheduled job" in summary


def test_all_simulated_scenarios():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for name in SCENARIOS:
            csv_path = tmp_dir / f"sim_{name}.csv"
            generate_csv(name, csv_path, cfg_path=ROOT / "config.json")
            status, actual = evaluate_scenario(name, csv_path, cfg_path=ROOT / "config.json")
            if name == "split_upload":
                assert status == "XFAIL", f"split_upload expected XFAIL, got {status} ({actual})"
            else:
                assert status == "PASS", f"{name} failed: {status} ({actual})"


def main():
    tests = [
        test_backup_new_dest,
        test_fast_and_slow_scans,
        test_messy_csv_logs_warnings_without_crashing,
        test_clean_csv_has_no_high_alerts,
        test_config_defaults_and_dismissal_handoff,
        test_all_simulated_scenarios,
    ]
    for fn in tests:
        fn()
        print(f"PASS {fn.__name__}")
    print(f"{len(tests)}/{len(tests)} tests passed.")


if __name__ == "__main__":
    main()
