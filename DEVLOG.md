# Tanya's notes

**16 Oct** — Kept the flow fields I actually look at during a shift.

**20 Oct** — Tried counting connections first. The same five busy machines took all the top slots.

**26 Oct** — The backup box comes up every evening even though the job is on the desk schedule.

**2 Nov** — There is a spread-out series of port contacts from one lab machine. I can see them in the sheet but never get an alert for it.

**9 Nov** — About two hundred rows disappear between the export and the report. I don't know which export is doing it.

**14 Nov** — Evidence line numbers helped. I wanted a quick way to decide what to open first.

**11 Dec** — Addressed all six notes for the next shift:
- *16 Oct (flow fields)*: Kept the seven core fields (`time`, `src_ip`, `dst_ip`, `port`, `protocol`, `bytes`, `duration`) and `Flow` / `Export` structures, moving `campus_network` into `config.json` (`config.py`).
- *20 Oct (raw connection counts)*: Kept threshold- and behavior-based detection over raw counts, with `upload_limit_mib`, `port_limit`, and `scan_window_hours` tunable in `config.json`.
- *26 Oct (evening backup)*: Added `expected_work` matching in `rules.py` so scheduled transfers (like `10.42.8.17` → `198.51.100.40` on `TCP/443`, `21:00-22:00 UTC`, `300–600 MiB`) are marked `Routine`, while changed destination/window/size is flagged as a `High` `Deviation`.
- *2 Nov (spread-out port contacts)*: Replaced fixed 15-minute buckets with a configurable `scan_window_hours` (6h) sliding window grouped by `(src, dst)` and merged overlapping windows—now catching `10.42.11.68` (`13` ports over `3h 48m`).
- *9 Nov (200 disappearing rows)*: Updated `time_utc()` in `flows.py` to accept both `"%Y-%m-%d %H:%M:%S"` and ISO UTC `"%Y-%m-%dT%H:%M:%SZ"`, and logged timestamp errors into `Export.issues` instead of silently skipping; all `20,000 / 20,000` rows now load.
- *14 Nov (what to open first & handoff)*: Added `High`/`Medium`/`Routine` priority sorting, plain-English `why` sentences, `--dismiss` / `--analyst` (`notes.json`), `--summary`, and the offline SOC HTML report with Shift handoff, Dismissed tracking, SVG host timelines, and host baseline comparisons.
