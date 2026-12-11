from datetime import datetime, timezone
import json
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parent / "notes.json"
DEFAULT_ANALYST = "Shift analyst"


def load(path: Path | None = None) -> dict[int, dict]:
    target = DEFAULT_PATH if path is None else Path(path)
    if not target.exists():
        return {}
    text = target.read_text(encoding="utf-8").strip()
    if not text:
        return {}
    raw = json.loads(text)
    if not isinstance(raw, list):
        raise ValueError("notes.json must contain a JSON list")
    notes = {}
    for item in raw:
        if isinstance(item, dict) and "line" in item:
            notes[int(item["line"])] = item
    return notes


def dismiss(line: int, reason: str, analyst: str | None = None, path: Path | None = None) -> dict:
    if line < 1:
        raise ValueError("line must be a positive CSV line number")
    cleaned_reason = reason.strip()
    if not cleaned_reason:
        raise ValueError("dismissal reason must not be empty")
    cleaned_analyst = (analyst or "").strip() or DEFAULT_ANALYST

    target = DEFAULT_PATH if path is None else Path(path)
    notes = load(target)
    entry = {
        "line": int(line),
        "reason": cleaned_reason,
        "analyst": cleaned_analyst,
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    notes[int(line)] = entry
    ordered = [notes[key] for key in sorted(notes)]
    target.write_text(json.dumps(ordered, indent=2) + "\n", encoding="utf-8")
    return entry
