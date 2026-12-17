"""Windows adapter discovery using structured PowerShell output."""

from __future__ import annotations

import ipaddress
import json
import subprocess
from dataclasses import dataclass


class AdapterDiscoveryError(RuntimeError):
    """Raised when Windows adapter configuration cannot be discovered."""


@dataclass(frozen=True)
class AdapterAddress:
    interface_alias: str
    interface_index: int
    address: ipaddress.IPv4Address
    prefix_length: int
    has_default_gateway: bool

    @property
    def network(self) -> ipaddress.IPv4Network:
        return ipaddress.IPv4Network(
            (self.address, self.prefix_length), strict=False
        )


_ADAPTER_QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
$rows = @(
  Get-NetIPConfiguration | ForEach-Object {
    $configuration = $_
    foreach ($address in @($configuration.IPv4Address)) {
      if ($null -ne $address) {
        [pscustomobject]@{
          alias = [string]$configuration.InterfaceAlias
          index = [int]$configuration.InterfaceIndex
          ip = [string]$address.IPAddress
          prefix = [int]$address.PrefixLength
          gateway = (@($configuration.IPv4DefaultGateway).Count -gt 0)
        }
      }
    }
  }
)
ConvertTo-Json -InputObject $rows -Compress
"""


def parse_adapter_output(output: str) -> list[AdapterAddress]:
    """Parse the machine-readable output of the adapter query."""
    try:
        rows = json.loads(output)
    except json.JSONDecodeError as exc:
        raise AdapterDiscoveryError("Windows returned invalid adapter data.") from exc
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        raise AdapterDiscoveryError("Windows returned an unexpected adapter-data shape.")

    adapters: list[AdapterAddress] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        try:
            address = ipaddress.IPv4Address(row["ip"])
            prefix = int(row["prefix"])
            index = int(row["index"])
            alias = str(row["alias"])
            has_gateway = str(row.get("gateway", "false")).lower() == "true"
            if not 0 <= prefix <= 32 or not alias:
                continue
        except (KeyError, TypeError, ValueError):
            continue
        if address.is_loopback or address.is_link_local or address.is_unspecified:
            continue
        adapters.append(
            AdapterAddress(alias, index, address, prefix, has_gateway)
        )
    return adapters


def discover_adapters(*, timeout_seconds: float = 10.0) -> list[AdapterAddress]:
    """Return usable adapter IPv4 addresses using built-in Windows PowerShell."""
    try:
        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                _ADAPTER_QUERY,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AdapterDiscoveryError(
            "Could not query Windows network adapters with PowerShell."
        ) from exc
    if result.returncode != 0:
        detail = result.stderr.strip() or "PowerShell returned an error."
        raise AdapterDiscoveryError(f"Adapter discovery failed: {detail}")
    return parse_adapter_output(result.stdout)


def select_adapter(
    adapters: list[AdapterAddress], interface: str | None = None
) -> AdapterAddress:
    """Choose one usable adapter or explain how to resolve ambiguity."""
    if interface:
        matches = [
            adapter
            for adapter in adapters
            if adapter.interface_alias.casefold() == interface.casefold()
            or str(adapter.interface_index) == interface
        ]
        if not matches:
            available = ", ".join(sorted({item.interface_alias for item in adapters}))
            raise AdapterDiscoveryError(
                f"Interface '{interface}' was not found. Available: {available or 'none'}."
            )
    else:
        gateway_matches = [item for item in adapters if item.has_default_gateway]
        matches = gateway_matches or adapters
        unique_interfaces = {item.interface_index for item in matches}
        if len(unique_interfaces) > 1:
            available = ", ".join(
                sorted({item.interface_alias for item in matches})
            )
            raise AdapterDiscoveryError(
                "More than one active adapter is eligible "
                f"({available}); choose one with --interface."
            )

    if not matches:
        raise AdapterDiscoveryError(
            "No usable IPv4 network adapter was found. Connect to a network "
            "or specify a different adapter."
        )
    if len(matches) > 1 and len({item.address for item in matches}) > 1:
        raise AdapterDiscoveryError(
            f"Interface '{matches[0].interface_alias}' has multiple IPv4 addresses; "
            "specify a target CIDR instead of relying on automatic subnet selection."
        )
    return matches[0]
