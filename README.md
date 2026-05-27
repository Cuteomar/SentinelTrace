# SentinelTrace

SentinelTrace is a lightweight Python toolkit for live evidence collection during security incidents. The toolkit gathers host metadata, process inventory, open ports, and active network connections, then exports structured reports in JSON and CSV format.

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/your-org/sentineltrace.git
   cd sentineltrace
   ```

2. Create and activate a virtual environment:
   ```bash
   python -m venv .venv
   .venv\Scripts\activate   # Windows
   source .venv/bin/activate  # Linux/macOS
   ```

3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

Run the toolkit from the command line:

```bash
python sentineltrace.py --json output/incident_report.json --csv-dir output/csv
```

This produces:
- `output/incident_report.json`
- `output/csv/processes.csv`
- `output/csv/listeners.csv`
- `output/csv/connections.csv`

Use the JSON file for aggregated forensic evidence and CSV files for quick triage or spreadsheet analysis.

## Code Overview

The toolkit includes the following core features:
- Host metadata collection: hostname, OS, architecture, uptime.
- Process enumeration: PID, process name, username, CPU, memory.
- Network activity capture: listening sockets and active connections.
- Structured export: JSON and CSV output.

## Technologies Used

- Python 3.8+
- `psutil` for process and network enumeration
- `socket`, `platform`, `time` for host metadata
- `argparse` for CLI behavior
- `json` and `csv` for structured report export
- Portable design for Windows and Linux

## Security Notes

- Use this toolkit only on systems where you are explicitly authorized to collect evidence.
- Do not run this tool on production systems without approval from incident response leadership.
- Treat generated reports as sensitive artifacts and protect them from unauthorized disclosure.
- This project is intended for defensive investigations, digital forensics training, and security operations.

## Learning Outcomes

This project demonstrates:
- Forensic evidence collection from a live host
- Process and network analysis using Python
- Structured reporting for incident investigations
- Cross-platform incident response automation
- Defensive automation that supports security operations teams

## Suggested Improvements

Future enhancements may include:
- memory dump collection for deeper forensic analysis
- integration with log analysis tools such as ELK or Timesketch
- timeline generation for incident reports
- encrypted report storage for secure evidence handling
