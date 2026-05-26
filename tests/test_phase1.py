# tests/test_phase1.py
import time
import subprocess
import pytest
from core.process_monitor import ProcessMonitor
from core.events import EventType
from db.database import DatabaseManager


def test_process_list_not_empty():
    m = ProcessMonitor()
    m.refresh()
    assert len(m.get_processes()) > 0


def test_process_started_event():
    """PROCESS_STARTED fires when we launch a subprocess."""
    m = ProcessMonitor()
    m.refresh()
    events = []
    m.add_callback(events.append)

    proc = subprocess.Popen(["sleep", "5"])
    time.sleep(0.2)
    m.refresh()

    proc.terminate()
    started_pids = [e.pid for e in events if e.type == EventType.PROCESS_STARTED]
    assert proc.pid in started_pids


def test_process_exited_event():
    """PROCESS_EXITED fires after a subprocess dies."""
    m = ProcessMonitor()
    proc = subprocess.Popen(["sleep", "5"])
    time.sleep(0.2)
    m.refresh()

    events = []
    m.add_callback(events.append)
    proc.terminate()
    time.sleep(0.3)
    m.refresh()

    exited_pids = [e.pid for e in events if e.type == EventType.PROCESS_EXITED]
    assert proc.pid in exited_pids


def test_database_insert_and_query():
    db = DatabaseManager(":memory:")
    from datetime import datetime
    db.insert_process(9999, "test_proc", 1, "root", datetime.now())
    db.insert_snapshot(9999, 1.5, 10.0, 5)
    db.insert_event(9999, "HIGH_CPU", "cpu=90")

    history = db.query_process_history(9999)
    assert len(history) == 1

    events = db.query_recent_events()
    assert any(row["pid"] == 9999 for row in events)
