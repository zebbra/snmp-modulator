"""Unit tests for NetboxClient.get_devices() — the fleet-wide-match safety
check and device-eligibility filtering.

Run with `pytest tests/` or directly:
    python -m pytest tests/test_netbox_client.py
"""
from __future__ import annotations

import os
import sys
from datetime import date
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from modulator import NetboxClient


class FakeDevice:
    def __init__(self, id, name, primary_ip4=None, custom_fields=None):
        self.id = id
        self.name = name
        self.primary_ip4 = primary_ip4
        self.custom_fields = custom_fields or {}


class FakeDeviceEndpoint:
    def __init__(self, all_devices, matcher=None):
        self._all = all_devices
        # matcher(dev, **kwargs) -> bool ; default: everything matches
        self._matcher = matcher or (lambda dev, **kw: True)

    def count(self, **kwargs):
        return sum(1 for d in self._all if self._matcher(d, **kwargs))

    def filter(self, **kwargs):
        return [d for d in self._all if self._matcher(d, **kwargs)]


def _client(devices, matcher=None) -> NetboxClient:
    client = NetboxClient.__new__(NetboxClient)
    client.nb = SimpleNamespace(dcim=SimpleNamespace(devices=FakeDeviceEndpoint(devices, matcher)))
    client._module_field = "snmp_exporter_module"
    client._auth_field = "snmp_auth_profile"
    client._interval_field = "snmp_polling_interval"
    client._timeout_field = "snmp_polling_timeout"
    client._fast_module_field = None
    client._fast_interval_field = None
    client._fast_timeout_field = None
    client._valid_modules = None
    client._valid_modules_fast = None
    return client


def _ip_addr(ip: str):
    return SimpleNamespace(address=f"{ip}/24")


def test_get_devices_refuses_filter_matching_entire_fleet() -> None:
    devices = [
        FakeDevice(1, "sw1", primary_ip4=_ip_addr("10.0.0.1")),
        FakeDevice(2, "sw2", primary_ip4=_ip_addr("10.0.0.2")),
    ]
    # Simulates NetBox silently ignoring an unknown/typo'd filter key and
    # returning the whole fleet regardless of the filter passed.
    client = _client(devices, matcher=lambda dev, **kw: True)
    result = client.get_devices(role_id=999)
    assert result == []


def test_get_devices_allows_filter_matching_a_subset() -> None:
    devices = [
        FakeDevice(1, "sw1", primary_ip4=_ip_addr("10.0.0.1"), custom_fields={"snmp_auth_profile": "public_v2"}),
        FakeDevice(2, "sw2", primary_ip4=_ip_addr("10.0.0.2"), custom_fields={"snmp_auth_profile": "public_v2"}),
    ]

    def matcher(dev, **kw):
        if "role_id" in kw:
            return dev.id == 1
        return True

    client = _client(devices, matcher)
    result = client.get_devices(role_id=4)
    assert [d.name for d in result] == ["sw1"]
    assert result[0].snmp_auth_profile == "public_v2"


def test_get_devices_skips_devices_without_primary_ip() -> None:
    devices = [
        FakeDevice(1, "sw1", primary_ip4=_ip_addr("10.0.0.1")),
        FakeDevice(2, "sw2-no-ip", primary_ip4=None),
    ]
    client = _client(devices)
    result = client.get_devices()
    assert [d.name for d in result] == ["sw1"]


def test_get_device_by_id_returns_device_without_primary_ip() -> None:
    devices = [FakeDevice(7, "sw-no-ip", custom_fields={"snmp_exporter_module": ["system"]})]
    client = _client(devices)
    client.nb.dcim.devices.get = lambda device_id: next((d for d in devices if d.id == device_id), None)

    device = client.get_device_by_id(7)

    assert device.name == "sw-no-ip"
    assert device.primary_ip == ""
    assert device.current_modules == ["system"]
    assert client.get_device_by_id(8) is None


# ── touch_field: written on real changes, left alone otherwise ────────────────

class RecordingDevice:
    def __init__(self, id, tags=()):
        self.id = id
        self.tags = list(tags)
        self.updates: list = []

    def update(self, payload):
        self.updates.append(payload)


def _client_for_writes(device, touch_field=None) -> NetboxClient:
    client = NetboxClient.__new__(NetboxClient)
    client.nb = SimpleNamespace(
        dcim=SimpleNamespace(devices=SimpleNamespace(get=lambda id: device)),
        extras=SimpleNamespace(tags=SimpleNamespace(get=lambda slug: SimpleNamespace(id=99, slug=slug))),
    )
    client._module_field   = "snmp_exporter_module"
    client._auth_field      = "snmp_auth_profile"
    client._interval_field  = "snmp_polling_interval"
    client._timeout_field   = "snmp_polling_timeout"
    client._touch_field     = touch_field
    client._valid_modules   = None
    return client


def test_update_snmp_modules_touches_when_configured() -> None:
    dev = RecordingDevice(1)
    client = _client_for_writes(dev, touch_field="snmp_modulator_last_updated")
    client.update_snmp_modules(1, ["if_mib"])
    assert dev.updates[0]["custom_fields"]["snmp_modulator_last_updated"] == date.today().isoformat()


def test_update_snmp_modules_no_touch_when_disabled() -> None:
    dev = RecordingDevice(1)
    client = _client_for_writes(dev, touch_field=None)
    client.update_snmp_modules(1, ["if_mib"])
    assert "snmp_modulator_last_updated" not in dev.updates[0]["custom_fields"]


def test_update_auth_profile_touches_when_configured() -> None:
    dev = RecordingDevice(1)
    client = _client_for_writes(dev, touch_field="snmp_modulator_last_updated")
    client.update_auth_profile(1, "public_v2")
    assert dev.updates[0]["custom_fields"]["snmp_modulator_last_updated"] == date.today().isoformat()


def test_apply_tag_changes_touches_when_configured() -> None:
    dev = RecordingDevice(1)
    client = _client_for_writes(dev, touch_field="snmp_modulator_last_updated")
    client.apply_tag_changes(1, ["fixme-snmp"], [])
    assert dev.updates[0]["custom_fields"]["snmp_modulator_last_updated"] == date.today().isoformat()
    assert "tags" in dev.updates[0]


def test_update_polling_not_touched_when_nothing_changes() -> None:
    # Regression: touch_field must reflect real changes only — a no-op polling
    # call (both interval and timeout None) must not write anything at all.
    dev = RecordingDevice(1)
    client = _client_for_writes(dev, touch_field="snmp_modulator_last_updated")
    client.update_polling(1)
    assert dev.updates == []


def test_update_polling_touches_when_value_changes() -> None:
    dev = RecordingDevice(1)
    client = _client_for_writes(dev, touch_field="snmp_modulator_last_updated")
    client.update_polling(1, interval="5m")
    assert dev.updates[0]["custom_fields"]["snmp_modulator_last_updated"] == date.today().isoformat()


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v"]))


# ── virtual machines ─────────────────────────────────────────────────────────

def _vm_client(devices=(), vms=()) -> NetboxClient:
    client = _client(list(devices))
    client.nb.virtualization = SimpleNamespace(virtual_machines=FakeDeviceEndpoint(list(vms)))
    return client


def test_get_devices_kind_vm_reads_virtual_machines() -> None:
    client = _vm_client(
        devices=[FakeDevice(1, "sw1", primary_ip4=SimpleNamespace(address="10.0.0.1/24"))],
        vms=[FakeDevice(1, "vm1", primary_ip4=SimpleNamespace(address="10.0.1.1/24"),
                        custom_fields={"snmp_exporter_module": ["system"]})],
    )
    vms = client.get_devices(kind="vm")
    assert [(v.id, v.name, v.kind, v.primary_ip, v.current_modules) for v in vms] == \
        [(1, "vm1", "vm", "10.0.1.1", ["system"])]
    assert [d.kind for d in client.get_devices()] == ["device"]


def test_get_devices_rejects_unknown_kind() -> None:
    with pytest.raises(ValueError):
        _vm_client().get_devices(kind="cluster")


def test_get_device_by_id_kind_vm() -> None:
    vm = FakeDevice(7, "vm7")
    client = _vm_client(vms=[vm])
    client.nb.virtualization.virtual_machines.get = lambda obj_id: vm if obj_id == 7 else None
    client.nb.dcim.devices.get = lambda obj_id: None
    assert client.get_device_by_id(7, "vm").kind == "vm"
    assert client.get_device_by_id(7) is None


def _host_client(devices=(), vms=(), ip_addresses=(), vm_ifaces=None):
    client = _vm_client(devices, vms)
    client.nb.ipam = SimpleNamespace(ip_addresses=SimpleNamespace(
        filter=lambda address: [a for a in ip_addresses if a.address == address]))
    client.nb.virtualization.interfaces = SimpleNamespace(get=lambda id: (vm_ifaces or {}).get(id))
    return client


def test_get_device_by_host_resolves_ip_on_a_vm_interface() -> None:
    vm = FakeDevice(3, "vm3", primary_ip4=SimpleNamespace(address="10.0.1.3/24"))
    addr = SimpleNamespace(address="10.0.1.3", assigned_object_type="virtualization.vminterface",
                           assigned_object=SimpleNamespace(id=30))
    client = _host_client(vms=[vm], ip_addresses=[addr],
                          vm_ifaces={30: SimpleNamespace(virtual_machine=SimpleNamespace(id=3))})
    found = client.get_device_by_host("10.0.1.3")
    assert (found.id, found.name, found.kind) == (3, "vm3", "vm")


def test_get_device_by_host_name_falls_back_to_vms() -> None:
    def by_name(dev, **kw):
        return "name__ie" not in kw or dev.name.lower() == kw["name__ie"].lower()

    vm = FakeDevice(4, "VM4", primary_ip4=SimpleNamespace(address="10.0.1.4/24"))
    client = _host_client(devices=[FakeDevice(4, "sw4", primary_ip4=SimpleNamespace(address="10.0.0.4/24"))])
    client.nb.dcim.devices = FakeDeviceEndpoint(client.nb.dcim.devices._all, by_name)
    client.nb.virtualization.virtual_machines = FakeDeviceEndpoint([vm], by_name)
    found = client.get_device_by_host("vm4")
    assert (found.id, found.kind) == (4, "vm")
    assert client.get_device_by_host("sw4").kind == "device"


def test_writes_with_kind_vm_go_to_the_vm_endpoint() -> None:
    dev, vm = RecordingDevice(1), RecordingDevice(1)
    client = _client_for_writes(dev, touch_field="snmp_modulator_last_updated")
    client.nb.virtualization = SimpleNamespace(virtual_machines=SimpleNamespace(get=lambda id: vm))
    client.update_snmp_modules(1, ["if_mib"], kind="vm")
    client.update_auth_profile(1, "public_v2", kind="vm")
    client.update_polling(1, interval="5m", kind="vm")
    client.apply_tag_changes(1, ["fixme-snmp"], [], kind="vm")
    client.touch(1, kind="vm")
    assert dev.updates == []
    assert len(vm.updates) == 5
    assert vm.updates[0]["custom_fields"]["snmp_exporter_module"] == ["if_mib"]
