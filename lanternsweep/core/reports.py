"""CSV, JSON, and human-readable scan report output."""

from __future__ import annotations

import csv
import json
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from lanternsweep.core.scanner import HostResult


def _host_data(host: HostResult) -> dict[str, object]:
    data = asdict(host)
    data["ip"] = str(host.ip)
    data["open_ports"] = list(host.open_ports)
    return data


def write_json(path: Path, hosts: Sequence[HostResult]) -> None:
    path.write_text(
        json.dumps([_host_data(host) for host in hosts], indent=2) + "\n",
        encoding="utf-8",
    )


def write_csv(path: Path, hosts: Sequence[HostResult]) -> None:
    fields = [
        "ip",
        "rtt_ms",
        "ttl",
        "os_guess",
        "hostname",
        "mac",
        "vendor",
        "open_ports",
        "label",
    ]
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        for host in hosts:
            row = _host_data(host)
            row["open_ports"] = ",".join(str(port) for port in host.open_ports)
            writer.writerow(row)


def format_text_report(hosts: Sequence[HostResult]) -> str:
    """Create a stable-width report sorted by the caller's numeric IP ordering."""
    columns = (
        ("IP", lambda host: str(host.ip)),
        ("RTT ms", lambda host: f"{host.rtt_ms:.1f}"),
        ("TTL", lambda host: str(host.ttl)),
        ("OS GUESS", lambda host: host.os_guess),
        ("MAC", lambda host: host.mac or "-"),
        ("VENDOR", lambda host: host.vendor or "-"),
        ("HOSTNAME", lambda host: host.hostname or "-"),
        ("PORTS", lambda host: ",".join(map(str, host.open_ports)) or "-"),
        ("LABEL", lambda host: host.label or "-"),
    )
    rows = [[render(host) for _, render in columns] for host in hosts]
    widths = [
        max(len(title), *(len(row[index]) for row in rows))
        for index, (title, _) in enumerate(columns)
    ]
    header = "  ".join(title.ljust(widths[i]) for i, (title, _) in enumerate(columns))
    separator = "  ".join("-" * width for width in widths)
    body = [
        "  ".join(value.ljust(widths[i]) for i, value in enumerate(row))
        for row in rows
    ]
    return "\n".join([header, separator, *body])


def write_text(path: Path, hosts: Sequence[HostResult]) -> None:
    path.write_text(format_text_report(hosts) + "\n", encoding="utf-8")
