"""Unit tests for webapp.database."""

import pytest

from scanner.parser import AccessPoint
from webapp.database import Database


def make_ap(ssid, bssid, signal=-50):
    return AccessPoint(ssid, bssid, 6, 2437, signal, "WPA2", "AES")


@pytest.fixture
def db(tmp_path):
    return Database(tmp_path / "test.db")


def test_save_scan_returns_incrementing_ids(db):
    id1 = db.save_scan([make_ap("A", "AA:BB:CC:DD:EE:01")])
    id2 = db.save_scan([make_ap("B", "AA:BB:CC:DD:EE:02")])
    assert id2 > id1


def test_get_scan_history_newest_first(db):
    db.save_scan([make_ap("A", "AA:BB:CC:DD:EE:01")])
    db.save_scan([make_ap("B", "AA:BB:CC:DD:EE:02")])
    history = db.get_scan_history()
    assert len(history) == 2
    assert history[0]["network_count"] == 1  # most recent scan listed first


def test_get_access_points_roundtrip(db):
    scan_id = db.save_scan([make_ap("A", "AA:BB:CC:DD:EE:01", signal=-42)])
    aps = db.get_access_points(scan_id)
    assert len(aps) == 1
    assert aps[0].ssid == "A"
    assert aps[0].signal_dbm == -42


def test_get_latest_and_previous_access_points(db):
    db.save_scan([make_ap("A", "AA:BB:CC:DD:EE:01")])
    db.save_scan([make_ap("B", "AA:BB:CC:DD:EE:02")])
    assert db.get_latest_access_points()[0].ssid == "B"
    assert db.get_previous_access_points()[0].ssid == "A"


def test_get_previous_access_points_empty_when_only_one_scan(db):
    db.save_scan([make_ap("A", "AA:BB:CC:DD:EE:01")])
    assert db.get_previous_access_points() == []


def test_get_latest_access_points_empty_db(db):
    assert db.get_latest_access_points() == []
    assert db.get_latest_scan_id() is None


def test_signal_history_tracks_multiple_scans(db):
    db.save_scan([make_ap("A", "AA:BB:CC:DD:EE:01", signal=-40)])
    db.save_scan([make_ap("A", "AA:BB:CC:DD:EE:01", signal=-55)])
    history = db.get_signal_history("AA:BB:CC:DD:EE:01")
    assert len(history) == 2
    assert history[0]["signal_dbm"] == -40  # oldest first
    assert history[1]["signal_dbm"] == -55


def test_notifications_add_and_retrieve(db):
    db.add_notification("new_network", "info", "Test message")
    notifications = db.get_notifications()
    assert len(notifications) == 1
    assert notifications[0]["message"] == "Test message"
    assert notifications[0]["read"] == 0


def test_mark_notifications_read(db):
    db.add_notification("new_network", "info", "Test message")
    db.mark_notifications_read()
    unread = db.get_notifications(unread_only=True)
    assert unread == []


def test_config_defaults_present(db):
    config = db.get_config()
    assert config["theme"] == "dark"
    assert config["scan_interval_minutes"] == "0"


def test_config_update(db):
    db.set_config({"theme": "light", "language": "en"})
    config = db.get_config()
    assert config["theme"] == "light"
    assert config["language"] == "en"
