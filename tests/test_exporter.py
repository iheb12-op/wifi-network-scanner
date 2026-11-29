"""Unit tests for scanner.exporter."""

import json

from scanner.parser import AccessPoint
from scanner.statistics import compute_statistics
from scanner import exporter


def make_sample_aps():
    return [
        AccessPoint("Net1", "AA:BB:CC:DD:EE:01", 6, 2437, -50, "WPA2", "AES"),
        AccessPoint("Net2", "AA:BB:CC:DD:EE:02", 11, 2462, -70, "Open", "None"),
    ]


def test_export_to_csv_creates_file(tmp_path, monkeypatch):
    monkeypatch.setattr(exporter, "REPORTS_DIR", tmp_path)
    aps = make_sample_aps()
    path = exporter.export_to_csv(aps, filename="test.csv")
    assert path.exists()
    content = path.read_text()
    assert "Net1" in content
    assert "Net2" in content


def test_export_to_json_creates_valid_json(tmp_path, monkeypatch):
    monkeypatch.setattr(exporter, "REPORTS_DIR", tmp_path)
    aps = make_sample_aps()
    path = exporter.export_to_json(aps, filename="test.json")
    data = json.loads(path.read_text())
    assert data["network_count"] == 2
    assert len(data["networks"]) == 2


def test_append_and_load_history(tmp_path, monkeypatch):
    monkeypatch.setattr(exporter, "REPORTS_DIR", tmp_path)
    monkeypatch.setattr(exporter, "HISTORY_FILE", tmp_path / "scan_history.jsonl")

    aps = make_sample_aps()
    stats = compute_statistics(aps)
    exporter.append_to_history(aps, stats)

    history = exporter.load_history()
    assert len(history) == 1
    assert history[0]["network_count"] == 2


def test_load_history_returns_empty_list_when_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(exporter, "HISTORY_FILE", tmp_path / "does_not_exist.jsonl")
    assert exporter.load_history() == []
