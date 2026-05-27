import argparse

from .core import build_report, write_csv, write_json


DESCRIPTION = (
    "SentinelTrace: collect host metadata, processes, and network evidence "
    "for incident response and live forensics."
)


def main() -> None:
    parser = argparse.ArgumentParser(description=DESCRIPTION)
    parser.add_argument(
        "--json",
        default="output/incident_report.json",
        help="Save structured report as JSON.",
    )
    parser.add_argument(
        "--csv-dir",
        default="output/csv",
        help="Save CSV tables to this directory.",
    )
    parser.add_argument(
        "--no-csv",
        action="store_true",
        help="Do not generate CSV exports.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print a short progress summary to stdout.",
    )
    args = parser.parse_args()

    report = build_report()
    write_json(args.json, report)

    if args.verbose:
        print(f"Wrote JSON report to {args.json}")

    if not args.no_csv:
        write_csv(
            f"{args.csv_dir}/processes.csv",
            report["processes"],
            ["pid", "name", "user", "cpu_pct", "memory_pct"],
        )
        write_csv(
            f"{args.csv_dir}/listeners.csv",
            report["network"]["listeners"],
            ["pid", "local_address", "remote_address", "status", "family", "type"],
        )
        write_csv(
            f"{args.csv_dir}/connections.csv",
            report["network"]["connections"],
            ["pid", "local_address", "remote_address", "status", "family", "type"],
        )
        if args.verbose:
            print(f"Wrote CSV reports to {args.csv_dir}")
