import ipaddress

from lanternsweep.core.enrichment import parse_arp_table, vendor_for_mac


def test_parse_arp_table_normalizes_mac_addresses():
    output = """
Interface: 192.168.1.10 --- 0x7
  Internet Address      Physical Address      Type
  192.168.1.1           00-1b-63-00-00-01     dynamic
"""

    assert parse_arp_table(output) == {
        ipaddress.IPv4Address("192.168.1.1"): "00:1B:63:00:00:01"
    }


def test_vendor_lookup_returns_none_for_unknown_ouis():
    assert vendor_for_mac("00:1B:63:00:00:01", {"001B63": "Apple"}) == "Apple"
    assert vendor_for_mac("02:00:00:00:00:01", {}) is None
