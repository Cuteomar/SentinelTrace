import csv
import json
import platform
import socket
import time
from pathlib import Path

import psutil


def collect_system_metadata() -> dict:
    """Collect host metadata for incident response analysis."""
    uptime_seconds = None
    try:
        uptime_seconds = int(time.time() - psutil.boot_time())
    except (OSError, AttributeError):
        uptime_seconds = -1

    return {
        "hostname": socket.gethostname(),
        "platform": platform.system(),
        "platform_release": platform.release(),
        "platform_version": platform.version(),
        "architecture": platform.machine(),
        "uptime_seconds": uptime_seconds,
    }


def list_processes() -> list[dict]:
    """Enumerate active processes with PID, owner, and resource usage."""
    processes = []
    for proc in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent"]):
        try:
            info = proc.info
            processes.append({
                "pid": info.get("pid"),
                "name": info.get("name"),
                "user": info.get("username"),
                "cpu_pct": info.get("cpu_percent"),
                "memory_pct": info.get("memory_percent"),
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return processes


def collect_network_activity() -> dict:
    """Capture listening ports and active network connections."""
    listeners = []
    connections = []

    for conn in psutil.net_connections(kind="inet"):
        local_address = ""
        remote_address = ""
        if conn.laddr:
            local_address = f"{conn.laddr.ip}:{conn.laddr.port}"
        if conn.raddr:
            remote_address = f"{conn.raddr.ip}:{conn.raddr.port}"

        record = {
            "pid": conn.pid,
            "local_address": local_address,
            "remote_address": remote_address,
            "status": conn.status,
            "family": conn.family.name if hasattr(conn.family, "name") else str(conn.family),
            "type": conn.type.name if hasattr(conn.type, "name") else str(conn.type),
        }

        if conn.status == psutil.CONN_LISTEN:
            listeners.append(record)
        else:
            connections.append(record)

    return {"listeners": listeners, "connections": connections}


def write_json(path: str, payload: dict) -> None:
    """Write a JSON report to disk."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)


def write_csv(path: str, rows: list[dict], fieldnames: list[str]) -> None:
    """Write a CSV table to disk."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def build_report() -> dict:
    """Compose the full incident response report."""
    return {
        "metadata": collect_system_metadata(),
        "processes": list_processes(),
        "network": collect_network_activity(),
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
