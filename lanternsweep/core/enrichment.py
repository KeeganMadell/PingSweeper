"""Best-effort hostname, ARP, vendor, and common-port enrichment."""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import subprocess
import threading
from importlib.resources import files

LOGGER = logging.getLogger(__name__)
_MAC_PATTERN = re.compile(r"^(?:[0-9a-f]{2}[-:]){5}[0-9a-f]{2}$", re.IGNORECASE)


def normalize_mac(mac: str) -> str:
    """Normalize a MAC address to uppercase colon-separated notation."""
    if not re.fullmatch(
        r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{12}",
        mac.strip(),
        re.IGNORECASE,
    ):
        raise ValueError(f"Invalid MAC address: '{mac}'.")
    compact = re.sub(r"[^0-9a-f]", "", mac, flags=re.IGNORECASE).upper()
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


def parse_arp_table(output: str) -> dict[ipaddress.IPv4Address, str]:
    """Extract IPv4/MAC pairs from the Windows ``arp -a`` output."""
    discovered: dict[ipaddress.IPv4Address, str] = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) < 2:
            continue
        try:
            address = ipaddress.IPv4Address(fields[0])
        except ipaddress.AddressValueError:
            continue
        mac_field = next(
            (field for field in fields[1:] if _MAC_PATTERN.fullmatch(field)), None
        )
        if mac_field:
            discovered[address] = normalize_mac(mac_field)
    return discovered


def load_oui_database() -> dict[str, str]:
    """Load the bundled, intentionally small offline OUI lookup table."""
    resource = files("lanternsweep.core").joinpath("oui.json")
    data = json.loads(resource.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Bundled OUI database must contain a JSON object.")
    return {str(prefix).upper(): str(vendor) for prefix, vendor in data.items()}


def vendor_for_mac(mac: str | None, oui_database: dict[str, str]) -> str | None:
    """Return a vendor for a known OUI, or ``None`` for unknown addresses."""
    if mac is None:
        return None
    normalized = normalize_mac(mac)
    return oui_database.get(normalized.replace(":", "")[:6])


def resolve_hostname(
    address: ipaddress.IPv4Address, *, netbios_timeout: float = 1.5
) -> str | None:
    """Try reverse DNS, then use a Windows NetBIOS name when available."""
    try:
        return socket.gethostbyaddr(str(address))[0].rstrip(".")
    except (socket.herror, socket.gaierror, TimeoutError):
        pass

    try:
        result = subprocess.run(
            ["nbtstat", "-A", str(address)],
            capture_output=True,
            text=True,
            encoding="mbcs",
            errors="replace",
            timeout=netbios_timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        LOGGER.debug("NetBIOS lookup failed for %s: %s", address, exc)
        return None
    if result.returncode != 0:
        return None

    for line in result.stdout.splitlines():
        match = re.match(r"^\s*([^\s<]+)\s+<20>\s+UNIQUE\b", line, re.IGNORECASE)
        if match:
            return match.group(1)
    return None


def read_arp_cache(*, timeout_seconds: float = 5.0) -> dict[ipaddress.IPv4Address, str]:
    """Read the local Windows ARP cache after pinging the target hosts."""
    try:
        result = subprocess.run(
            ["arp", "-a"],
            capture_output=True,
            text=True,
            encoding="mbcs",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        LOGGER.warning("Could not read the ARP cache: %s", exc)
        return {}
    if result.returncode != 0:
        LOGGER.warning("Could not read the ARP cache: %s", result.stderr.strip())
        return {}
    return parse_arp_table(result.stdout)


def check_ports(
    address: ipaddress.IPv4Address,
    ports: tuple[int, ...],
    *,
    timeout_seconds: float = 0.3,
    cancel_event: threading.Event | None = None,
) -> tuple[int, ...]:
    """Return TCP ports that accept a connection within the short probe timeout."""
    open_ports: list[int] = []
    for port in ports:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            with socket.create_connection(
                (str(address), port), timeout=timeout_seconds
            ):
                open_ports.append(port)
        except OSError:
            continue
    return tuple(open_ports)
