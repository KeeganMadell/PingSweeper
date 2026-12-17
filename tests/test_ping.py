import pytest

from lanternsweep.core.ping import guess_os, parse_ping_output


@pytest.mark.parametrize(
    ("output", "ttl", "rtt"),
    [
        ("Reply from 192.168.1.2: bytes=32 time=4ms TTL=64", 64, 4.0),
        ("Reply from 192.168.1.2: bytes=32 time<1ms TTL=128", 128, 0.5),
        ("Reply from 192.168.1.2: bytes=32 TTL=255", 255, 0.0),
    ],
)
def test_parse_successful_echo_reply(output, ttl, rtt):
    reply = parse_ping_output(output)

    assert reply is not None
    assert reply.ttl == ttl
    assert reply.rtt_ms == rtt


@pytest.mark.parametrize(
    "output",
    [
        "Request timed out.",
        "Destination host unreachable.",
        "TTL expired in transit.",
        "Reply from 192.168.1.2: bytes=32 TTL=0",
    ],
)
def test_non_echo_responses_are_not_live(output):
    assert parse_ping_output(output) is None


def test_ttl_os_guess_is_intentionally_rough():
    assert guess_os(63) == "Linux/Unix"
    assert guess_os(128) == "Windows"
    assert guess_os(255) == "Network device"
