# Network Watch

Read [START-HERE.md](START-HERE.md) for a five-minute shift walkthrough and
[PS.md](PS.md) for the challenge.

Network Watch reads a simulated firewall flow export offline, surfaces port
scans and large outbound flows with plain-English handoff context, and writes a
single-file dark SOC HTML report to `out/network.html`.

## What changed

- **No silent drops (`flows.py`)**: `time_utc()` accepts both space-separated
  UTC (`YYYY-MM-DD HH:MM:SS`) and ISO UTC (`YYYY-MM-DDTHH:MM:SSZ`) formats, and
  unparseable timestamps are logged in row warnings instead of skipped silently.
- **External configuration (`config.json`, `config.py`)**: Thresholds
  (`upload_limit_mib`, `port_limit`, `scan_window_hours`, `campus_network`) and
  `expected_work` schedules are loaded from JSON with safe defaults.
- **Sliding-window scan detection (`rules.py`)**: Detects fast and slow TCP
  port scans per `(src, dst)` over `scan_window_hours`, merging overlapping
  windows and recording the first contact line per port.
- **Routine vs. deviation & priority (`rules.py`)**: Classifies large outbound
  flows as `Routine`, `Deviation` (listing differing fields), or `Unexplained`,
  assigns `High` / `Medium` / `Routine` priority with a one-sentence `why`, and
  sorts alerts by priority then time.
- **Offline SOC report & shift handoff (`report.py`, `report.css`, `notes.py`)**:
  Generates a standalone HTML report with **Shift handoff**, **Investigate
  first**, **Alert cards**, **Dismissed** (backed by `notes.json`), inline SVG
  **Host timeline**, **Unusual for this host** baselines, and **Data quality**.

## Usage

Run with Python 3.10 or newer:

```sh
python watch.py
```

### Options

- `csv`: Flow export path (defaults to `data/flows.csv`).
- `--config PATH`: JSON config path (defaults to `config.json` next to `watch.py`).
- `--output PATH`: HTML report output path (defaults to `out/network.html`).
- `--kind KIND`: Filter alerts by `Port activity` or `Large outbound flow`.
- `--host IP`: Filter alerts for one source IP address.
- `--limit N`: Maximum open alerts shown in terminal output (default `30`).
- `--dismiss LINE "reason"`: Record a dismissal in `notes.json` for the alert containing `LINE`.
- `--analyst NAME`: Optional analyst name recorded with `--dismiss`.
- `--summary`: Print a plain-text incident summary for the department office.

Use `--help` for full terminal options. The supplied flow records are simulated.

## Running tests

Run the test suite from the repository root:

```sh
python tests/test_rules.py
```

Test fixtures in `tests/` cover backup destination deviations
(`backup_new_dest.csv`), fast and slow scans (`scans.csv`), malformed/mixed rows
(`messy.csv`), and normal traffic (`clean.csv`).

See [desk notes](data/desk-notes.txt) for the campus layout and scheduled
work, and [DEVLOG.md](DEVLOG.md) for development notes.
