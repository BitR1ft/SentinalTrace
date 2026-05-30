# core/replay.py
import sqlite3
import logging
import time
import threading
from db.database import DatabaseManager

logger = logging.getLogger(__name__)


class ForensicReplay:
    """Replays a saved session from a SQLite database at configurable speed."""

    def __init__(self, db_path: str):
        self.db_path  = db_path
        self._speed   = 1.0
        self._paused  = False
        self._running = False
        self._callbacks = []

    def add_callback(self, fn):
        self._callbacks.append(fn)

    def set_speed(self, speed: float):
        self._speed = max(0.1, speed)

    def pause(self):
        self._paused = True

    def resume(self):
        self._paused = False

    def stop(self):
        self._running = False

    def run(self):
        """Load events from DB and replay them. Call from a thread."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        events = conn.execute(
            "SELECT * FROM events ORDER BY timestamp ASC"
        ).fetchall()
        conn.close()

        if not events:
            logger.warning("No events found in %s", self.db_path)
            return

        logger.info("Replaying %d events from %s", len(events), self.db_path)
        self._running = True
        prev_ts = None

        for evt in events:
            if not self._running:
                break
            while self._paused:
                time.sleep(0.1)

            # Simulate timing between events
            if prev_ts:
                try:
                    from datetime import datetime
                    t1 = datetime.fromisoformat(str(prev_ts))
                    t2 = datetime.fromisoformat(str(evt["timestamp"]))
                    gap = (t2 - t1).total_seconds() / self._speed
                    if 0 < gap < 5:
                        time.sleep(gap)
                except Exception:
                    pass

            for fn in self._callbacks:
                try:
                    fn(dict(evt))
                except Exception:
                    pass
            prev_ts = evt["timestamp"]

        self._running = False
        logger.info("Replay complete")
