import csv
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from math import isfinite
from pathlib import Path

from config import load as load_config

CAMPUS = ip_network(load_config().campus_network)
COLUMNS = ("time", "src_ip", "dst_ip", "port", "protocol", "bytes", "duration")


@dataclass(frozen=True)
class Flow:
    time: datetime
    src: str
    dst: str
    port: int
    protocol: str
    size: int
    duration: float
    line: int

    @property
    def outbound(self):
        return internal(self.src) and not internal(self.dst)


@dataclass(frozen=True)
class Export:
    label: str
    records: int
    flows: list[Flow]
    issues: list[tuple[int, str]]

    @property
    def sources(self):
        return len({row.src for row in self.flows})

    @property
    def period(self):
        if not self.flows:
            return "No flow timestamps"
        start, end = self.flows[0].time, self.flows[-1].time
        return f"{start:%Y-%m-%d %H:%M:%S} to {end:%Y-%m-%d %H:%M:%S} UTC"


def internal(host, campus=CAMPUS):
    network = ip_network(campus) if isinstance(campus, str) else campus
    return ip_address(host) in network


def time_utc(value):
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    raise ValueError(f"invalid UTC timestamp: {value}")


def parse_row(fields, time, line):
    src, dst = (str(ip_address(fields[key])) for key in ("src_ip", "dst_ip"))
    port = int(fields["port"])
    size = int(fields["bytes"])
    duration = float(fields["duration"])
    protocol = fields["protocol"].upper()
    if not 0 <= port <= 65535:
        raise ValueError("port is outside 0–65535")
    if size < 0 or duration < 0 or not isfinite(duration):
        raise ValueError("byte count and duration must be nonnegative and finite")
    if protocol not in ("TCP", "UDP", "ICMP"):
        raise ValueError("protocol must be TCP, UDP or ICMP")
    return Flow(time, src, dst, port, protocol, size, duration, line)


def read(path: Path):
    flows = []
    issues = []
    records = 0
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        if reader.fieldnames is None:
            return Export(path.name, records, flows, issues)
        reader.fieldnames = [name.strip().lower() for name in reader.fieldnames]
        missing = set(COLUMNS).difference(reader.fieldnames)
        if missing:
            raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
        if len(set(reader.fieldnames)) != len(reader.fieldnames):
            raise ValueError("Duplicate column names")
        for row in reader:
            records += 1
            if None in row or any(row[key] is None for key in COLUMNS):
                issues.append((reader.line_num, "column count does not match the header"))
                continue
            fields = {key: row[key].strip() for key in COLUMNS}
            try:
                stamp = time_utc(fields["time"])
            except ValueError as error:
                issues.append((reader.line_num, str(error)))
                continue
            try:
                flows.append(parse_row(fields, stamp, reader.line_num))
            except ValueError as error:
                issues.append((reader.line_num, str(error)))
    flows.sort(key=lambda row: (row.time, row.line))
    return Export(path.name, records, flows, issues)
