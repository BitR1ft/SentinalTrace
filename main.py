# main.py
import argparse
import logging
import sys
import threading

from core.process_monitor import ProcessMonitor
from core.events import EventType
from db.database import DatabaseManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s"
)
logger = logging.getLogger("sentineltrace")


def make_db_callback(db: DatabaseManager, monitor: ProcessMonitor):
    """Returns an event handler that writes everything to SQLite."""
    def on_event(evt):
        if evt.type == EventType.PROCESS_STARTED:
            pi = monitor.get_processes().get(evt.pid)
            if pi:
                db.insert_process(pi.pid, pi.name, pi.ppid, pi.user, pi.start_time)
        elif evt.type == EventType.PROCESS_EXITED:
            db.update_process_end(evt.pid)
        else:
            db.insert_event(evt.pid, evt.type.name, str(evt.data))
        # Snapshot on every event
        pi = monitor.get_processes().get(evt.pid)
        if pi:
            db.insert_snapshot(pi.pid, pi.cpu, pi.mem_rss, pi.fd_count)
    return on_event


def cmd_list(monitor: ProcessMonitor):
    monitor.refresh()
    procs = sorted(monitor.get_processes().values(), key=lambda p: p.pid)
    print(f"\n{'PID':>7}  {'NAME':<22}  {'CPU%':>6}  {'MEM(MB)':>9}  {'STATUS'}")
    print("-" * 60)
    for p in procs:
        print(f"{p.pid:>7}  {p.name:<22}  {p.cpu:>6.1f}  {p.mem_rss:>9.1f}  {p.status}")
    print(f"\n{len(procs)} processes\n")


def cmd_tree(monitor: ProcessMonitor):
    monitor.refresh()
    procs = monitor.get_processes()
    tree  = monitor.get_tree()

    def _print(pid, depth=0):
        p = procs.get(pid)
        name = p.name if p else "?"
        print("  " * depth + f"└─ {name} ({pid})")
        for child in tree.get(pid, []):
            _print(child, depth + 1)

    # Find roots (ppid not in process list)
    pids = set(procs)
    roots = [pid for pid in pids if procs[pid].ppid not in pids]
    for r in sorted(roots)[:5]:   # limit output
        _print(r)


def cmd_monitor(monitor: ProcessMonitor, db: DatabaseManager, interval: float):
    monitor.poll_interval = interval
    monitor.add_callback(make_db_callback(db, monitor))
    monitor.add_callback(lambda e: print(e))

    print("SentinelTrace monitoring — press Ctrl+C to stop\n")
    t = threading.Thread(target=monitor.run, daemon=True)
    t.start()
    try:
        t.join()
    except KeyboardInterrupt:
        monitor.stop()
        print("\nMonitor stopped.")


def main():
    parser = argparse.ArgumentParser(description="SentinelTrace v0.1")
    parser.add_argument("--list",     action="store_true", help="List processes and exit")
    parser.add_argument("--tree",     action="store_true", help="Print process tree and exit")
    parser.add_argument("--monitor",  action="store_true", help="Start live monitor")
    parser.add_argument("--pid",      type=int,            help="Monitor a specific PID")
    parser.add_argument("--interval", type=float, default=1.0, help="Poll interval (seconds)")
    parser.add_argument("--db",       default="sentineltrace.db", help="SQLite DB path")
    args = parser.parse_args()

    logger.info("SentinelTrace v0.1 — started")
    monitor = ProcessMonitor(poll_interval=args.interval)
    db      = DatabaseManager(db_path=args.db)

    if args.list:
        cmd_list(monitor)
    elif args.tree:
        cmd_tree(monitor)
    elif args.monitor:
        cmd_monitor(monitor, db, args.interval)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
