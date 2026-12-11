import argparse
import csv
from ipaddress import ip_address
from pathlib import Path
import sys
import webbrowser

from config import load as load_config
from flows import read
from notes import DEFAULT_PATH as NOTES_PATH, dismiss as save_dismissal, load as load_notes
from report import console, incident_summary, write_html
from rules import KINDS, scan, select

ROOT = Path(__file__).resolve().parent


def line_limit(value):
    count = int(value)
    if count < 0:
        raise argparse.ArgumentTypeError("expected zero or more")
    return count


def host_arg(value):
    try:
        return str(ip_address(value))
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected an IP address") from error


def arguments():
    parser = argparse.ArgumentParser(description="Read a firewall flow export.")
    parser.add_argument("csv", nargs="?", type=Path, help="flow export CSV path")
    parser.add_argument("--input", type=Path, help="flow export CSV path, defaults to data/flows.csv")
    parser.add_argument("--config", type=Path, default=ROOT / "config.json",
                        help="JSON config path, defaults to config.json next to watch.py")
    parser.add_argument("--out", "--output", dest="out", type=Path, default=Path("out/network.html"),
                        help="HTML report path, defaults to out/network.html")
    parser.add_argument("--open", action="store_true",
                        help="open the generated report in the default browser")
    parser.add_argument("--kind", choices=KINDS, help="show one type of alert")
    parser.add_argument("--host", type=host_arg, help="show alerts for one source address")
    parser.add_argument("--limit", type=line_limit, default=30,
                        help="maximum alerts to show in the terminal, default 30")
    parser.add_argument("--dismiss", nargs=2, metavar=("LINE", "REASON"), action="append",
                        help="dismiss an alert by CSV line number and reason")
    parser.add_argument("--analyst", help="analyst name recorded with --dismiss")
    parser.add_argument("--summary", action="store_true",
                        help="print a short plain-text incident summary for the department office")
    return parser.parse_args()


def _resolve_input(args):
    if args.csv is not None and args.input is not None:
        raise ValueError("pass the CSV path either positionally or with --input, not both")
    return args.input or args.csv or (ROOT / "data" / "flows.csv")


def main():
    args = arguments()
    try:
        csv_path = _resolve_input(args)
        if not csv_path.exists():
            raise ValueError(f"input file not found: {csv_path}")
        if not csv_path.is_file():
            raise ValueError(f"input path is not a file: {csv_path}")
        if csv_path.resolve() == args.out.resolve():
            raise ValueError("choose an output path different from the input")
        if args.dismiss:
            for line_text, reason in args.dismiss:
                try:
                    line_num = int(line_text)
                except ValueError as error:
                    raise ValueError(f"dismiss line must be an integer: {line_text}") from error
                save_dismissal(line_num, reason, analyst=args.analyst, path=NOTES_PATH)
        cfg = load_config(args.config)
        notes = load_notes(NOTES_PATH)
        export = read(csv_path)
        if not export.flows:
            detail = f" ({len(export.issues)} row warning(s))" if export.issues else ""
            raise ValueError(f"no valid flow rows found in {csv_path}{detail}")
        alerts = select(scan(export, cfg), kind=args.kind, host=args.host)
        write_html(args.out, export, alerts, notes=notes)
    except (OSError, ValueError, csv.Error) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    if args.summary:
        print(incident_summary(export, alerts, notes=notes))
    else:
        print(console(export, alerts, args.limit, notes=notes))
        print(f"Report: {args.out}")
    if args.open:
        webbrowser.open(args.out.resolve().as_uri())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
