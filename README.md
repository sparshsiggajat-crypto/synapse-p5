# Network Watch

Read [START-HERE.md](START-HERE.md) for a five-minute shift walkthrough and
[PS.md](PS.md) for the challenge.

Network Watch reads a simulated firewall flow export offline, surfaces port
scans and large outbound flows with plain-English handoff context, and writes a
single-file offline SOC HTML report.

## Quick start

Run with Python 3.10 or newer:

```sh
python watch.py --open
```

On Windows, you can also double-click `run.bat` (or run `run.bat` from a
terminal) to generate `out/network.html` and open it in your default browser.

## Live demo

- [Live demo (GitHub Pages)](https://<your-username>.github.io/<your-repo>/) *(replace with your published Pages URL)*

## Screenshot

> ![Network Watch SOC report screenshot](docs/screenshot.png)
> *(Add a screenshot of `out/network.html` or `docs/index.html` at `docs/screenshot.png`)*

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
  first**, interactive filters/search/sort, **Alert cards**, **Dismissed**
  (backed by `notes.json`), inline SVG **Host timeline**, **Unusual for this
  host** baselines, light/dark theme toggle, and **Data quality**.

## CLI options

- `--input PATH` (or positional `csv`): Flow export CSV path (defaults to `data/flows.csv`).
- `--out PATH` (`--output PATH`): HTML report path (defaults to `out/network.html`).
- `--open`: Open the finished report in the default browser.
- `--config PATH`: JSON config path (defaults to `config.json` next to `watch.py`).
- `--kind KIND`: Filter alerts by `Port activity` or `Large outbound flow`.
- `--host IP`: Filter alerts for one source IP address.
- `--limit N`: Maximum open alerts shown in terminal output (default `30`).
- `--dismiss LINE "reason"`: Record a dismissal in `notes.json` for the alert containing `LINE`.
- `--analyst NAME`: Optional analyst name recorded with `--dismiss`.
- `--summary`: Print a plain-text incident summary for the department office.

Use `--help` for full terminal options. The supplied flow records are simulated.

## Publishing to GitHub Pages

Pushing to `main` triggers `.github/workflows/pages.yml`, which runs:

```sh
python watch.py --out docs/index.html
```

and deploys `docs/` to GitHub Pages.

## Running tests

Run the test suite from the repository root:

```sh
python tests/test_rules.py
```

Test fixtures in `tests/` cover backup destination deviations
(`backup_new_dest.csv`), fast and slow scans (`scans.csv`), malformed/mixed rows
(`messy.csv`), and normal traffic (`clean.csv`).

## Scenarios

Use `simulate.py` to generate synthetic 2,000-row exports and verify detection:

```sh
python simulate.py --list
python simulate.py --scenario exfil --out tests/sim_exfil.csv --run
python simulate.py --all
```

| Scenario | Description | Expected result |
| --- | --- | --- |
| `backup_ok` | Backup matching `config.json` schedule | `Routine` |
| `backup_new_dest` | Backup to a different destination | `High`, `Deviation` (`dst` differs) |
| `backup_wrong_time` | Backup at `03:10` UTC | `High`, `Deviation` (`window` differs) |
| `backup_wrong_size` | Backup at `900 MiB` | `High`, `Deviation` (`size` differs) |
| `exfil` | One `300 MiB` upload to unknown IP | `High`, `Unexplained` |
| `slow_scan` | 13 ports over 4 hours | `Medium`, `Port activity` |
| `fast_scan` | 20 ports in 5 minutes | `Medium`, `Port activity` |
| `just_under` | 11 ports (limit 12) | No scan alert |
| `split_upload` | Ten `40 MiB` flows (`400 MiB` total) | Known gap (`XFAIL`) |
| `messy` | Mixed timestamps, bad port, negative bytes, wrong columns | Row warnings, no crash |
| `clean` | Normal campus traffic only | No `High` alerts |

**Known limitation (`split_upload`)**: `rules.py` evaluates `upload_limit_mib`
(`100 MiB`) per individual flow record rather than aggregating outbound bytes per
`(src, dst)` over a time window, so ten `40 MiB` transfers (`400 MiB` total) do
not trigger a `Large outbound flow` alert yet.

See [desk notes](data/desk-notes.txt) for the campus layout and scheduled
work, and [DEVLOG.md](DEVLOG.md) for development notes.
