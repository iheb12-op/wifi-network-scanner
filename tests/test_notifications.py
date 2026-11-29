"""Unit tests for webapp.notifications."""

import pytest

from scanner.parser import AccessPoint
from webapp.database import Database
from webapp.notifications import generate_notifications


def make_ap(ssid, bssid, signal=-50, security="WPA2"):
    return AccessPoint(ssid, bssid, 6, 2437, signal, security, "AES")


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "test.db")


def test_first_scan_generates_single_notification(db):
    count = generate_notifications(db, [], [make_ap("A", "AA:BB:CC:DD:EE:01")])
    assert count == 1
    notifications = db.get_notifications()
    assert notifications[0]["type"] == "scan_complete"


def test_new_network_notification(db):
    old = [make_ap("A", "AA:BB:CC:DD:EE:01")]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01"), make_ap("B", "AA:BB:CC:DD:EE:02")]
    generate_notifications(db, old, new)
    notifications = db.get_notifications()
    assert any(n["type"] == "new_network" for n in notifications)


def test_disappeared_network_notification(db):
    old = [make_ap("A", "AA:BB:CC:DD:EE:01"), make_ap("B", "AA:BB:CC:DD:EE:02")]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01")]
    generate_notifications(db, old, new)
    notifications = db.get_notifications()
    assert any(n["type"] == "network_disappeared" for n in notifications)


def test_security_change_notification(db):
    old = [make_ap("A", "AA:BB:CC:DD:EE:01", security="WPA2")]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01", security="Open")]
    generate_notifications(db, old, new)
    notifications = db.get_notifications()
    assert any(n["type"] == "security_change" for n in notifications)
