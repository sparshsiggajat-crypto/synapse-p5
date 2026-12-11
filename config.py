from dataclasses import dataclass
from ipaddress import ip_network
import json
from pathlib import Path

DEFAULT_PATH = Path(__file__).resolve().parent / "config.json"


@dataclass(frozen=True)
class Config:
    upload_limit_mib: float = 100
    port_limit: int = 12
    scan_window_hours: float = 6
    campus_network: str = "10.42.0.0/16"
    expected_work: tuple[dict, ...] = ()


def _get_value(raw, key, default):
    value = raw.get(key)
    return default if value is None else value


def load(path: Path | None = None) -> Config:
    target = DEFAULT_PATH if path is None else Path(path)
    if not target.exists():
        return Config()
    raw = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("config must be a JSON object")

    defaults = Config()
    campus = str(_get_value(raw, "campus_network", defaults.campus_network))
    ip_network(campus)

    upload_limit_mib = float(_get_value(raw, "upload_limit_mib", defaults.upload_limit_mib))
    port_limit = int(_get_value(raw, "port_limit", defaults.port_limit))
    scan_window_hours = float(_get_value(raw, "scan_window_hours", defaults.scan_window_hours))
    expected_raw = _get_value(raw, "expected_work", defaults.expected_work)
    if not isinstance(expected_raw, (list, tuple)):
        raise ValueError("expected_work must be a list")

    return Config(
        upload_limit_mib=upload_limit_mib,
        port_limit=port_limit,
        scan_window_hours=scan_window_hours,
        campus_network=campus,
        expected_work=tuple(expected_raw),
    )
