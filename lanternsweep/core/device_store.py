"""Persistent known-device memory and scan-to-scan change detection."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from lanternsweep.core.enrichment import normalize_mac
from lanternsweep.core.scanner import HostResult


@dataclass(frozen=True)
class DeviceChange:
    kind: str
    mac: str
    ip: str | None
    previous_ip: str | None = None
    label: str | None = None


def default_data_directory() -> Path:
    """Return the per-user Windows application data directory."""
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "NetSentinel"
    return Path.home() / "AppData" / "Roaming" / "NetSentinel"


class DeviceStore:
    """Read, update, and atomically persist the known-device JSON file."""

    def __init__(self, directory: Path) -> None:
        self.path = directory / "devices.json"
        self.devices = self._load()

    def _load(self) -> dict[str, dict[str, object]]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Could not read device history at {self.path}: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError(f"Device history at {self.path} must be a JSON object.")

        records: dict[str, dict[str, object]] = {}
        for mac, record in data.items():
            if not isinstance(record, dict):
                raise ValueError(f"Invalid record for MAC address {mac!r}.")
            try:
                normalized = normalize_mac(mac)
            except ValueError as exc:
                raise ValueError(f"Invalid MAC address in device history: {mac!r}.") from exc
            records[normalized] = record
        return records

    def set_label(self, specification: str) -> str:
        """Set a friendly name using ``MAC=label`` syntax."""
        mac_text, separator, label = specification.partition("=")
        if not separator or not label.strip():
            raise ValueError("Labels must use MAC=NAME syntax and NAME cannot be empty.")
        mac = normalize_mac(mac_text.strip())
        record = self.devices.setdefault(
            mac,
            {
                "ip": None,
                "hostname": None,
                "vendor": None,
                "label": None,
                "first_seen": None,
                "last_seen": None,
                "online": False,
            },
        )
        record["label"] = label.strip()
        self._save()
        return mac

    def diff_and_update(
        self, hosts: Iterable[HostResult], *, scan_complete: bool = True
    ) -> list[DeviceChange]:
        """Diff observed MACs and persist state; incomplete scans never mark offline."""
        now = datetime.now(timezone.utc).isoformat()
        observed: dict[str, HostResult] = {}
        for host in hosts:
            if host.mac:
                observed[normalize_mac(host.mac)] = host

        changes: list[DeviceChange] = []
        for mac, host in observed.items():
            previous = self.devices.get(mac)
            previous_ip = previous.get("ip") if previous else None
            label = str(previous["label"]) if previous and previous.get("label") else None
            first_seen = previous.get("first_seen") if previous else None
            if previous is None or first_seen is None:
                changes.append(DeviceChange("NEW", mac, str(host.ip), label=label))
            elif not bool(previous.get("online", False)):
                changes.append(
                    DeviceChange(
                        "BACK ONLINE",
                        mac,
                        str(host.ip),
                        previous_ip=str(previous_ip) if previous_ip else None,
                        label=label,
                    )
                )
            if previous_ip and str(previous_ip) != str(host.ip):
                changes.append(
                    DeviceChange(
                        "IP CHANGED",
                        mac,
                        str(host.ip),
                        previous_ip=str(previous_ip),
                        label=label,
                    )
                )

            self.devices[mac] = {
                "ip": str(host.ip),
                "hostname": host.hostname,
                "vendor": host.vendor,
                "label": label,
                "first_seen": first_seen or now,
                "last_seen": now,
                "online": True,
            }

        if scan_complete:
            for mac, record in self.devices.items():
                if bool(record.get("online", False)) and mac not in observed:
                    ip_value = record.get("ip")
                    label = str(record["label"]) if record.get("label") else None
                    changes.append(
                        DeviceChange(
                            "OFFLINE",
                            mac,
                            str(ip_value) if ip_value else None,
                            label=label,
                        )
                    )
                    record["online"] = False

        self._save()
        return changes

    def label_for(self, mac: str | None) -> str | None:
        if not mac:
            return None
        record = self.devices.get(normalize_mac(mac))
        value = record.get("label") if record else None
        return str(value) if value else None

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = self.path.with_name(self.path.name + ".tmp")
        try:
            temporary_path.write_text(
                json.dumps(self.devices, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            temporary_path.replace(self.path)
        except OSError as exc:
            raise OSError(f"Could not save device history at {self.path}: {exc}") from exc
