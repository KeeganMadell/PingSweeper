"""Argument parsing and user-facing workflow for Net Sentinel."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import math
import os
import time
from dataclasses import replace
from pathlib import Path

from lanternsweep import __version__
from lanternsweep.core.adapters import (
    AdapterDiscoveryError,
    discover_adapters,
    select_adapter,
)
from lanternsweep.core.device_store import (
    DeviceChange,
    DeviceStore,
    default_data_directory,
)
from lanternsweep.core.reports import (
    format_text_report,
    write_csv,
    write_json,
    write_text,
)
from lanternsweep.core.ping import PingReply
from lanternsweep.core.scanner import HostResult, ScanOutcome, scan_targets
from lanternsweep.core.targets import (
    MAX_TARGETS,
    estimate_target_count,
    network_hosts,
    parse_targets,
)

LOGGER = logging.getLogger("lanternsweep")
COMMON_PORTS = (22, 80, 443, 445, 3389, 5900, 8080)
WARN_TARGET_COUNT = 65_536


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _workers(value: str) -> int:
    number = _positive_int(value)
    if number > 512:
        raise argparse.ArgumentTypeError("must not exceed 512")
    return number


def _timeout(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number of seconds") from exc
    if not 0.05 <= seconds <= 60:
        raise argparse.ArgumentTypeError("must be between 0.05 and 60 seconds")
    return seconds


def _watch_interval(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number of seconds") from exc
    if not math.isfinite(seconds) or not 0 < seconds <= 86_400:
        raise argparse.ArgumentTypeError("must be greater than zero and at most one day")
    return seconds


def _retries(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if not 0 <= number <= 10:
        raise argparse.ArgumentTypeError("must be between 0 and 10")
    return number


def _ports(value: str | None) -> tuple[int, ...]:
    if value is None:
        return COMMON_PORTS
    try:
        parsed = tuple(sorted({int(item.strip()) for item in value.split(",")}))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "ports must be comma-separated numbers"
        ) from exc
    if not parsed or any(port < 1 or port > 65535 for port in parsed):
        raise argparse.ArgumentTypeError("ports must be between 1 and 65535")
    return parsed


def _is_windows() -> bool:
    return os.name == "nt"


def _selected_ports(value: str | None) -> tuple[int, ...]:
    if value is None:
        return ()
    return _ports(value or None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="net-sentinel",
        description=(
            "Discover responsive IPv4 hosts on a Windows LAN. "
            "ICMP-filtered devices may not appear."
        ),
        epilog=(
            "Only scan networks you own or have permission to test. "
            "Scanning uses Windows ping; host discovery is not proof that "
            "a device is absent."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="?",
        help=(
            "IPv4 address, CIDR, range, or comma-separated combination "
            "(for example 192.168.1.0/24,192.168.1.10-50)"
        ),
    )
    parser.add_argument(
        "--interface",
        help="adapter alias or index to use when selecting the default subnet",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="list usable IPv4 adapters and exit",
    )
    parser.add_argument(
        "--workers",
        type=_workers,
        default=100,
        help="maximum concurrent ping requests (default: 100; max: 512)",
    )
    parser.add_argument(
        "--timeout",
        type=_timeout,
        default=1.0,
        metavar="SECONDS",
        help="timeout per ping attempt (default: 1.0; range: 0.05-60)",
    )
    parser.add_argument(
        "--retries",
        type=_retries,
        default=0,
        help="additional attempts after a failed ping (default: 0)",
    )
    parser.add_argument(
        "--ports",
        nargs="?",
        const="",
        metavar="PORTS",
        help=(
            "check common TCP ports on live hosts, or a comma-separated "
            "list such as 22,80,443"
        ),
    )
    parser.add_argument(
        "--watch",
        type=_watch_interval,
        metavar="SECONDS",
        help="repeat scans at this interval and print only observed changes",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        metavar="FILE",
        help="write the scan results as CSV",
    )
    parser.add_argument(
        "--json",
        type=Path,
        metavar="FILE",
        help="write the scan results as JSON",
    )
    parser.add_argument(
        "--text",
        type=Path,
        metavar="FILE",
        help="write a readable text report",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        help="override the default %%APPDATA%%\\NetSentinel device-history folder",
    )
    parser.add_argument(
        "--label",
        action="append",
        default=[],
        metavar="MAC=NAME",
        help="assign or update a friendly label (may be repeated)",
    )
    parser.add_argument(
        "--allow-large",
        action="store_true",
        help="allow scans larger than 65,536 addresses (maximum: 1,000,000)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="show diagnostic logging",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _print_interfaces() -> None:
    adapters = discover_adapters()
    if not adapters:
        print("No usable IPv4 network adapters were found.")
        return
    for adapter in adapters:
        gateway = "default route" if adapter.has_default_gateway else "no default route"
        print(
            f"{adapter.interface_alias} (index {adapter.interface_index}): "
            f"{adapter.address}/{adapter.prefix_length} - {gateway}"
        )


def _resolve_targets(
    target_expression: str | None, interface: str | None, allow_large: bool
) -> list[ipaddress.IPv4Address]:
    if target_expression:
        estimate = estimate_target_count(target_expression)
        if estimate > WARN_TARGET_COUNT:
            print(
                f"Warning: this scan contains at least {estimate:,} addresses "
                "(larger than /16)."
            )
            if not allow_large:
                raise ValueError(
                    "Pass --allow-large to continue with this scan."
                )
        if estimate > MAX_TARGETS:
            raise ValueError(f"Scans are limited to {MAX_TARGETS:,} addresses.")
        return parse_targets(target_expression)

    adapters = discover_adapters()
    adapter = select_adapter(adapters, interface)
    network = adapter.network
    print(
        f"Using {adapter.interface_alias}: {adapter.address}/{adapter.prefix_length}; "
        f"scanning {network}"
    )
    estimate = network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2
    if estimate > WARN_TARGET_COUNT:
        print(
            f"Warning: this scan contains {estimate:,} addresses (larger than /16)."
        )
        if not allow_large:
            raise ValueError("Pass --allow-large to continue with this scan.")
    if estimate > MAX_TARGETS:
        raise ValueError(f"Scans are limited to {MAX_TARGETS:,} addresses.")
    return network_hosts(network)


def _progress(
    completed: int,
    total: int,
    address: ipaddress.IPv4Address,
    reply: PingReply | None,
    *,
    show_live_hosts: bool = True,
) -> None:
    if show_live_hosts and reply is not None:
        print(f"\n[+] {address} responded", flush=True)
    print(f"\rProgress: {completed}/{total}", end="", flush=True)


def _display_changes(changes: list[DeviceChange]) -> None:
    for change in changes:
        subject = change.label or change.mac
        if change.kind == "IP CHANGED":
            detail = f"{change.previous_ip} -> {change.ip}"
        else:
            detail = change.ip or "last known address unavailable"
        print(f"[{change.kind}] {subject}: {detail}")


def _print_initial_watch_state(hosts: tuple[HostResult, ...]) -> None:
    print(f"Watch baseline: {len(hosts)} responsive host(s).")
    for host in hosts:
        if not host.mac:
            print(f"[SEEN, UNTRACKED] {host.ip} (no MAC address in ARP cache)")


def _watch_untracked_changes(
    previous: set[str], hosts: tuple[HostResult, ...]
) -> set[str]:
    current = {str(host.ip) for host in hosts if not host.mac}
    for address in sorted(current - previous, key=ipaddress.IPv4Address):
        print(f"[SEEN, UNTRACKED] {address}")
    for address in sorted(previous - current, key=ipaddress.IPv4Address):
        print(f"[OFFLINE, UNTRACKED] {address}")
    return current


def _with_labels(hosts: tuple[HostResult, ...], store: DeviceStore) -> tuple[HostResult, ...]:
    return tuple(
        replace(host, label=store.label_for(host.mac)) for host in hosts
    )


def _write_exports(
    args: argparse.Namespace, hosts: tuple[HostResult, ...], *, quiet: bool = False
) -> None:
    for destination, writer in (
        (args.csv, write_csv),
        (args.json, write_json),
        (args.text, write_text),
    ):
        if destination is not None:
            writer(destination, hosts)
            if not quiet:
                print(f"Wrote {destination}")


def _scan_once(
    targets: list[ipaddress.IPv4Address],
    args: argparse.Namespace,
    store: DeviceStore,
    *,
    watch: bool,
    first_watch_scan: bool,
) -> tuple[ScanOutcome, tuple[HostResult, ...]]:
    print(f"Scanning {len(targets):,} target(s)...")
    outcome = scan_targets(
        targets,
        workers=args.workers,
        timeout_seconds=args.timeout,
        retries=args.retries,
        ports=_selected_ports(args.ports),
        on_progress=lambda completed, total, address, reply: _progress(
            completed,
            total,
            address,
            reply,
            show_live_hosts=not watch,
        ),
    )
    print()
    hosts = _with_labels(outcome.hosts, store)
    changes = store.diff_and_update(hosts, scan_complete=not outcome.interrupted)

    if watch:
        if first_watch_scan:
            _print_initial_watch_state(hosts)
        _display_changes(changes)
    else:
        print(format_text_report(hosts))
        print(
            f"\n{len(hosts)} host(s) responded; "
            f"{outcome.attempted}/{outcome.total} target(s) completed."
        )
        if changes:
            print("\nDevice changes:")
            _display_changes(changes)

    if outcome.interrupted:
        print("Scan interrupted; completed results are shown.")
    _write_exports(args, hosts, quiet=watch)
    return outcome, hosts


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )

    if args.ports is not None:
        try:
            _ports(args.ports or None)
        except argparse.ArgumentTypeError as exc:
            parser.error(str(exc))

    if not _is_windows() and not args.list_interfaces:
        parser.error("Net Sentinel scans Windows networks and must run on Windows.")

    try:
        if args.list_interfaces:
            _print_interfaces()
            return 0

        targets = _resolve_targets(args.targets, args.interface, args.allow_large)
        if not targets:
            parser.error("The selected target contains no usable host addresses.")
        if len(targets) > MAX_TARGETS:
            parser.error(f"Scans are limited to {MAX_TARGETS:,} addresses.")

        store = DeviceStore(args.data_dir or default_data_directory())
        for label in args.label:
            store.set_label(label)

        if args.watch is None:
            outcome, _ = _scan_once(
                targets, args, store, watch=False, first_watch_scan=False
            )
            return 130 if outcome.interrupted else 0

        previous_untracked: set[str] = set()
        first_scan = True
        while True:
            outcome, hosts = _scan_once(
                targets,
                args,
                store,
                watch=True,
                first_watch_scan=first_scan,
            )
            if outcome.interrupted:
                return 130
            if first_scan:
                previous_untracked = {
                    str(host.ip) for host in hosts if not host.mac
                }
                first_scan = False
            else:
                previous_untracked = _watch_untracked_changes(
                    previous_untracked, hosts
                )
            print(f"\nNext scan in {args.watch:g} seconds. Press Ctrl+C to stop.")
            time.sleep(args.watch)
    except (AdapterDiscoveryError, OSError, ValueError) as exc:
        LOGGER.error("%s", exc)
        return 2
    except KeyboardInterrupt:
        print("\nStopped.")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
