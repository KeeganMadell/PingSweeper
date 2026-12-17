"""IPv4 target parsing and safe subnet expansion."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator

IPv4Address = ipaddress.IPv4Address
IPv4Network = ipaddress.IPv4Network

MAX_TARGETS = 1_000_000


def _expand_segment(segment: str) -> Iterator[IPv4Address]:
    token = segment.strip()
    if not token:
        raise ValueError("Empty target between commas.")

    if "/" in token:
        try:
            network = ipaddress.ip_network(token, strict=False)
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR target '{token}': {exc}") from exc
        if not isinstance(network, ipaddress.IPv4Network):
            raise ValueError(f"Only IPv4 targets are supported: '{token}'.")
        yield from network.hosts()
        return

    bounds = _range_bounds(token)
    if bounds:
        yield from _inclusive_range(*bounds)
        return

    try:
        yield ipaddress.IPv4Address(token)
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid IPv4 target '{token}'.") from exc


def _inclusive_range(
    start: IPv4Address, end: IPv4Address
) -> Iterator[IPv4Address]:
    for numeric_ip in range(int(start), int(end) + 1):
        yield IPv4Address(numeric_ip)


def _range_bounds(segment: str) -> tuple[IPv4Address, IPv4Address] | None:
    token = segment.strip()
    full_range = re.fullmatch(r"(.+?)\s*-\s*(.+)", token)
    if full_range:
        try:
            start = ipaddress.IPv4Address(full_range.group(1).strip())
        except ipaddress.AddressValueError:
            start = None
        try:
            end = ipaddress.IPv4Address(full_range.group(2).strip())
        except ipaddress.AddressValueError:
            end = None
        if start is not None and end is not None:
            if end < start:
                raise ValueError(f"Range end precedes its start: '{token}'.")
            return start, end

        short_end = re.fullmatch(r"\d{1,3}", full_range.group(2).strip())
        if start is None or short_end is None:
            raise ValueError(f"Invalid IPv4 range '{token}'.")
        end_octet = int(short_end.group())
        if end_octet > 255:
            raise ValueError(f"Range end must be between 0 and 255: '{token}'.")
        octets = str(start).split(".")
        end = ipaddress.IPv4Address(".".join((*octets[:3], str(end_octet))))
        if end < start:
            raise ValueError(f"Range end precedes its start: '{token}'.")
        return start, end
    return None


def parse_targets(expression: str, *, max_targets: int = MAX_TARGETS) -> list[IPv4Address]:
    """Parse comma-separated IPv4s, CIDRs, and inclusive address ranges."""
    if not expression.strip():
        raise ValueError("Target expression cannot be empty.")
    if max_targets < 1:
        raise ValueError("max_targets must be positive.")

    found: set[IPv4Address] = set()
    for segment in expression.split(","):
        for address in _expand_segment(segment):
            found.add(address)
            if len(found) > max_targets:
                raise ValueError(
                    f"Target expression exceeds the {max_targets:,}-address limit."
                )
    return sorted(found)


def network_hosts(network: IPv4Network) -> list[IPv4Address]:
    """Return scan candidates, including both endpoints for /31 and /32."""
    return list(network.hosts())


def estimate_target_count(expression: str) -> int:
    """Return an upper-bound count without expanding network-sized inputs."""
    total = 0
    for segment in expression.split(","):
        token = segment.strip()
        if not token:
            raise ValueError("Empty target between commas.")
        if "/" in token:
            try:
                network = ipaddress.ip_network(token, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR target '{token}': {exc}") from exc
            if not isinstance(network, ipaddress.IPv4Network):
                raise ValueError(f"Only IPv4 targets are supported: '{token}'.")
            total += network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2
        else:
            bounds = _range_bounds(token)
            if bounds:
                total += int(bounds[1]) - int(bounds[0]) + 1
            else:
                try:
                    ipaddress.IPv4Address(token)
                except ipaddress.AddressValueError as exc:
                    raise ValueError(f"Invalid IPv4 target '{token}'.") from exc
                total += 1
    return total
