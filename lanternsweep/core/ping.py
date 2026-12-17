"""Windows ping execution and output interpretation."""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class PingReply:
    rtt_ms: float
    ttl: int


def parse_ping_output(output: str) -> PingReply | None:
    """Accept an affirmative echo reply, not timeout/unreachable/TTL-expired text."""
    ttl_match = re.search(r"\bTTL\s*=\s*(\d{1,3})\b", output, re.IGNORECASE)
    if not ttl_match:
        return None

    ttl = int(ttl_match.group(1))
    if not 1 <= ttl <= 255:
        return None

    time_match = re.search(
        r"\btime\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms\b",
        output,
        re.IGNORECASE,
    )
    if not time_match:
        return PingReply(rtt_ms=0.0, ttl=ttl)

    rtt_ms = float(time_match.group(2))
    if time_match.group(1) == "<" and rtt_ms == 1:
        rtt_ms = 0.5
    return PingReply(rtt_ms=rtt_ms, ttl=ttl)


def guess_os(ttl: int) -> str:
    """Make a deliberately rough OS-family guess from the received TTL."""
    if ttl <= 64:
        return "Linux/Unix"
    if ttl <= 128:
        return "Windows"
    return "Network device"


def ping_host(
    address: ipaddress.IPv4Address,
    *,
    timeout_seconds: float,
    retries: int,
    cancel_event: threading.Event,
) -> PingReply | None:
    """Ping one IPv4 address, stopping promptly when the scan is interrupted."""
    timeout_ms = max(1, round(timeout_seconds * 1000))
    for _ in range(retries + 1):
        if cancel_event.is_set():
            return None

        started = time.monotonic()
        process = subprocess.Popen(
            ["ping", "-n", "1", "-w", str(timeout_ms), str(address)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if os.name == "nt"
            else 0,
        )
        output = b""
        deadline = started + timeout_seconds + 2.0
        while process.poll() is None:
            if cancel_event.wait(0.05):
                process.terminate()
                try:
                    output, _ = process.communicate(timeout=0.5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    output, _ = process.communicate()
                return None
            if time.monotonic() >= deadline:
                process.kill()
                output, _ = process.communicate()
                break
        else:
            output, _ = process.communicate()

        decoded = output.decode(errors="replace")
        reply = parse_ping_output(decoded)
        if process.returncode == 0 and reply is not None:
            if reply.rtt_ms == 0.0:
                elapsed_ms = (time.monotonic() - started) * 1000
                return PingReply(rtt_ms=elapsed_ms, ttl=reply.ttl)
            return reply
    return None
