# tests/test_phase5.py
import os, pytest
from core.config import ConfigManager
from db.database import DatabaseManager
from core.report import ReportGenerator


def test_config_loads_defaults():
    cfg = ConfigManager("config/config.yaml")
    assert cfg.get("monitor", "poll_interval") == 1.0
    assert cfg.get("database", "retention_days") == 7


def test_config_missing_file():
    cfg = ConfigManager("/nonexistent/path.yaml")
    # Should fall back to defaults without crashing
    assert cfg.get("monitor", "poll_interval") == 1.0


def test_config_reload():
    cfg = ConfigManager("config/config.yaml")
    cfg.reload()
    assert cfg.get("logging", "level") == "INFO"


def test_report_json():
    db = DatabaseManager(":memory:")
    from datetime import datetime
    db.insert_process(1234, "test", 1, "root", datetime.now())
    db.insert_event(1234, "HIGH_CPU", "cpu=95")

    rg   = ReportGenerator(db)
    path = rg.generate_json("/tmp/test_report.json")
    assert os.path.exists(path)
    import json
    with open(path) as f:
        data = json.load(f)
    assert data["tool"] == "SentinelTrace v1.0"
    assert data["total_events"] >= 1


def test_report_html():
    db = DatabaseManager(":memory:")
    rg = ReportGenerator(db)
    path = rg.generate_html("/tmp/test_report.html")
    assert os.path.exists(path)
    with open(path) as f:
        content = f.read()
    assert "SentinelTrace Report" in content
