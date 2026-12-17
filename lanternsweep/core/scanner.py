"""Concurrent scanning orchestration and scan result models."""

from __future__ import annotations

import ipaddress
import logging
import threading
from concurrent.futures import (
    FIRST_COMPLETED,
    Future,
    ThreadPoolExecutor,
    as_completed,
    wait,
)
from dataclasses import dataclass, replace
from typing import Callable, Sequence

from lanternsweep.core.enrichment import (
    check_ports,
    load_oui_database,
    read_arp_cache,
    resolve_hostname,
    vendor_for_mac,
)
from lanternsweep.core.ping import PingReply, guess_os, ping_host

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class HostResult:
    ip: ipaddress.IPv4Address
    rtt_ms: float
    ttl: int
    os_guess: str
    hostname: str | None = None
    mac: str | None = None
    vendor: str | None = None
    open_ports: tuple[int, ...] = ()
    label: str | None = None


@dataclass(frozen=True)
class ScanOutcome:
    hosts: tuple[HostResult, ...]
    attempted: int
    total: int
    interrupted: bool


ProgressCallback = Callable[[int, int, ipaddress.IPv4Address, PingReply | None], None]


def _enrich_host(
    host: HostResult,
    ports: tuple[int, ...],
    cancel_event: threading.Event,
) -> HostResult:
    if cancel_event.is_set():
        return host
    hostname = resolve_hostname(host.ip)
    open_ports = (
        check_ports(host.ip, ports, cancel_event=cancel_event) if ports else ()
    )
    return replace(host, hostname=hostname, open_ports=open_ports)


def scan_targets(
    targets: Sequence[ipaddress.IPv4Address],
    *,
    workers: int = 100,
    timeout_seconds: float = 1.0,
    retries: int = 0,
    ports: tuple[int, ...] = (),
    on_progress: ProgressCallback | None = None,
) -> ScanOutcome:
    """Scan targets concurrently, retaining completed results after Ctrl+C."""
    if not targets:
        raise ValueError("At least one target is required.")
    if workers < 1:
        raise ValueError("workers must be positive.")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive.")
    if retries < 0:
        raise ValueError("retries cannot be negative.")

    cancel_event = threading.Event()
    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="netsentinel")
    target_iterator = iter(targets)
    futures: dict[Future[PingReply | None], ipaddress.IPv4Address] = {}
    replies: dict[ipaddress.IPv4Address, PingReply] = {}
    attempted = 0
    interrupted = False

    def submit_next() -> bool:
        try:
            address = next(target_iterator)
        except StopIteration:
            return False
        futures[
            executor.submit(
                ping_host,
                address,
                timeout_seconds=timeout_seconds,
                retries=retries,
                cancel_event=cancel_event,
            )
        ] = address
        return True

    try:
        for _ in range(min(len(targets), workers * 2)):
            submit_next()
        while futures:
            done, _ = wait(futures, return_when=FIRST_COMPLETED)
            for future in done:
                address = futures.pop(future)
                reply = future.result()
                attempted += 1
                if reply is not None:
                    replies[address] = reply
                if on_progress is not None:
                    on_progress(attempted, len(targets), address, reply)
                submit_next()
    except KeyboardInterrupt:
        interrupted = True
        cancel_event.set()
        for future in futures:
            future.cancel()
    finally:
        executor.shutdown(wait=True, cancel_futures=True)

    arp_cache = read_arp_cache()
    oui_database = load_oui_database()
    basic_hosts = [
        HostResult(
            ip=address,
            rtt_ms=reply.rtt_ms,
            ttl=reply.ttl,
            os_guess=guess_os(reply.ttl),
            mac=arp_cache.get(address),
            vendor=vendor_for_mac(arp_cache.get(address), oui_database),
        )
        for address, reply in sorted(replies.items())
    ]

    enriched_by_ip: dict[ipaddress.IPv4Address, HostResult] = {}
    if basic_hosts:
        enrichment_executor = ThreadPoolExecutor(
            max_workers=min(workers, len(basic_hosts)),
            thread_name_prefix="netsentinel-enrich",
        )
        enrichment_futures = {
            enrichment_executor.submit(_enrich_host, host, ports, cancel_event): host
            for host in basic_hosts
        }
        try:
            for future in as_completed(enrichment_futures):
                host = enrichment_futures[future]
                enriched_by_ip[host.ip] = future.result()
        except KeyboardInterrupt:
            interrupted = True
            cancel_event.set()
            LOGGER.info("Enrichment interrupted; keeping completed ping results.")
            for future in enrichment_futures:
                future.cancel()
        finally:
            enrichment_executor.shutdown(wait=True, cancel_futures=True)

    enriched = [enriched_by_ip.get(host.ip, host) for host in basic_hosts]

    return ScanOutcome(
        hosts=tuple(sorted(enriched, key=lambda host: int(host.ip))),
        attempted=attempted,
        total=len(targets),
        interrupted=interrupted,
    )
