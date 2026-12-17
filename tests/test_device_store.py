import ipaddress

from lanternsweep.core.device_store import DeviceStore
from lanternsweep.core.scanner import HostResult


def _host(address: str, mac: str = "00-1B-63-00-00-01") -> HostResult:
    return HostResult(
        ip=ipaddress.IPv4Address(address),
        rtt_ms=1.2,
        ttl=64,
        os_guess="Linux/Unix",
        mac=mac,
    )


def test_device_diff_reports_new_ip_change_offline_and_return(tmp_path):
    store = DeviceStore(tmp_path)
    assert [change.kind for change in store.diff_and_update([_host("192.168.1.2")])] == [
        "NEW"
    ]

    moved = store.diff_and_update([_host("192.168.1.9")])
    assert [(change.kind, change.previous_ip, change.ip) for change in moved] == [
        ("IP CHANGED", "192.168.1.2", "192.168.1.9")
    ]

    offline = store.diff_and_update([])
    assert [(change.kind, change.ip) for change in offline] == [
        ("OFFLINE", "192.168.1.9")
    ]
    assert [change.kind for change in store.diff_and_update([_host("192.168.1.9")])] == [
        "BACK ONLINE"
    ]


def test_incomplete_scan_does_not_mark_unobserved_devices_offline(tmp_path):
    store = DeviceStore(tmp_path)
    store.diff_and_update([_host("192.168.1.2")])

    assert store.diff_and_update([], scan_complete=False) == []
    assert store.devices["00:1B:63:00:00:01"]["online"] is True


def test_labels_are_persisted_and_attached_to_newly_seen_devices(tmp_path):
    store = DeviceStore(tmp_path)
    store.set_label("00-1b-63-00-00-01=Office printer")
    changes = store.diff_and_update([_host("192.168.1.2")])

    assert changes[0].label == "Office printer"
    assert DeviceStore(tmp_path).label_for("00:1B:63:00:00:01") == "Office printer"
