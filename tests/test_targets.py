import ipaddress

import pytest

from lanternsweep.core.targets import (
    estimate_target_count,
    network_hosts,
    parse_targets,
)


def test_parse_mixed_targets_deduplicates_and_sorts_numerically():
    actual = parse_targets(
        "192.168.1.10-12,192.168.1.11,192.168.1.2,192.168.1.8/31"
    )

    assert [str(address) for address in actual] == [
        "192.168.1.2",
        "192.168.1.8",
        "192.168.1.9",
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12",
    ]


def test_parse_full_ipv4_range():
    actual = parse_targets("192.168.1.10-192.168.1.12")

    assert [str(address) for address in actual] == [
        "192.168.1.10",
        "192.168.1.11",
        "192.168.1.12",
    ]


def test_network_host_rules_cover_slash_31_and_slash_32():
    assert [str(ip) for ip in network_hosts(ipaddress.IPv4Network("192.0.2.0/31"))] == [
        "192.0.2.0",
        "192.0.2.1",
    ]
    assert [str(ip) for ip in network_hosts(ipaddress.IPv4Network("192.0.2.1/32"))] == [
        "192.0.2.1"
    ]


@pytest.mark.parametrize(
    "expression",
    [
        "",
        "192.168.1.4-2",
        "192.168.1.1-256",
        "192.168.1.1/33",
        "2001:db8::1",
        "192.168.1.1,,192.168.1.2",
    ],
)
def test_invalid_targets_have_clear_errors(expression):
    with pytest.raises(ValueError):
        parse_targets(expression)


def test_target_count_estimate_does_not_expand_a_cidr():
    assert estimate_target_count("192.168.0.1/16") == 65_534
    assert estimate_target_count("192.168.1.1-192.168.1.254") == 254


def test_parse_targets_enforces_expansion_limit():
    with pytest.raises(ValueError, match="limit"):
        parse_targets("192.168.0.1/24", max_targets=10)
