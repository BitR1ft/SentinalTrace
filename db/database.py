# db/database.py
import sqlite3
import logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)


class DatabaseManager:
    def __init__(self, db_path: str = "sentineltrace.db"):
        self.db_path = db_path
        self._conn   = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._create_tables()
        logger.info("Database opened at %s", db_path)

    # ------------------------------------------------------------------ #
    #  Schema                                                              #
    # ------------------------------------------------------------------ #

    def _create_tables(self):
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS processes (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                pid        INTEGER NOT NULL,
                name       TEXT,
                ppid       INTEGER,
                user       TEXT,
                start_time TEXT,
                end_time   TEXT,
                status     TEXT
            );

            CREATE TABLE IF NOT EXISTS process_snapshots (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                pid         INTEGER NOT NULL,
                cpu_percent REAL,
                mem_rss     REAL,
                fd_count    INTEGER,
                timestamp   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                pid         INTEGER NOT NULL,
                event_type  TEXT NOT NULL,
                description TEXT,
                timestamp   TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS syscall_events (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                pid          INTEGER NOT NULL,
                syscall_name TEXT,
                args         TEXT,
                return_value TEXT,
                direction    TEXT,
                timestamp    TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                pid         INTEGER NOT NULL,
                rule_name   TEXT,
                score       REAL,
                severity    TEXT,
                description TEXT,
                timestamp   TEXT NOT NULL
            );
        """)
        self._conn.commit()

    # ------------------------------------------------------------------ #
    #  Writes                                                              #
    # ------------------------------------------------------------------ #

    def insert_process(self, pid, name, ppid, user, start_time):
        self._conn.execute(
            "INSERT INTO processes (pid,name,ppid,user,start_time,status) "
            "VALUES (?,?,?,?,?,'running')",
            (pid, name, ppid, user, str(start_time))
        )
        self._conn.commit()

    def update_process_end(self, pid):
        self._conn.execute(
            "UPDATE processes SET end_time=?, status='exited' "
            "WHERE pid=? AND end_time IS NULL",
            (str(datetime.now()), pid)
        )
        self._conn.commit()

    def insert_snapshot(self, pid, cpu, mem_rss, fd_count):
        self._conn.execute(
            "INSERT INTO process_snapshots (pid,cpu_percent,mem_rss,fd_count,timestamp) "
            "VALUES (?,?,?,?,?)",
            (pid, cpu, mem_rss, fd_count, str(datetime.now()))
        )
        self._conn.commit()

    def insert_event(self, pid, event_type, description=""):
        self._conn.execute(
            "INSERT INTO events (pid,event_type,description,timestamp) VALUES (?,?,?,?)",
            (pid, event_type, description, str(datetime.now()))
        )
        self._conn.commit()

    # ------------------------------------------------------------------ #
    #  Queries                                                             #
    # ------------------------------------------------------------------ #

    def query_process_history(self, pid, limit=1000):
        cur = self._conn.execute(
            "SELECT * FROM process_snapshots WHERE pid=? ORDER BY timestamp DESC LIMIT ?",
            (pid, limit)
        )
        return cur.fetchall()

    def query_recent_events(self, limit=100):
        cur = self._conn.execute(
            "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
        )
        return cur.fetchall()

    def cleanup_old_snapshots(self, days: int = 7):
        cutoff = datetime.now().timestamp() - days * 86400
        self._conn.execute(
            "DELETE FROM process_snapshots WHERE timestamp < datetime(?, 'unixepoch')",
            (cutoff,)
        )
        self._conn.commit()

    def close(self):
        self._conn.close()
