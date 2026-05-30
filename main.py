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


def make_db_callback(db, monitor):
    def on_event(evt):
        if evt.type == EventType.PROCESS_STARTED:
            pi = monitor.get_processes().get(evt.pid)
            if pi:
                db.insert_process(pi.pid, pi.name, pi.ppid, pi.user, pi.start_time)
        elif evt.type == EventType.PROCESS_EXITED:
            db.update_process_end(evt.pid)
        else:
            db.insert_event(evt.pid, evt.type.name, str(evt.data))
        pi = monitor.get_processes().get(evt.pid)
        if pi:
            db.insert_snapshot(pi.pid, pi.cpu, pi.mem_rss, pi.fd_count)
    return on_event


def cmd_list(monitor):
    monitor.refresh()
    procs = sorted(monitor.get_processes().values(), key=lambda p: p.pid)
    print(f"\n{'PID':>7}  {'NAME':<22}  {'CPU%':>6}  {'MEM(MB)':>9}  {'STATUS'}")
    print("-" * 60)
    for p in procs:
        print(f"{p.pid:>7}  {p.name:<22}  {p.cpu:>6.1f}  {p.mem_rss:>9.1f}  {p.status}")
    print(f"\n{len(procs)} processes\n")


def cmd_tree(monitor):
    monitor.refresh()
    procs = monitor.get_processes()
    tree  = monitor.get_tree()

    def _print(pid, depth=0):
        p    = procs.get(pid)
        name = p.name if p else "?"
        print("  " * depth + f"└─ {name} ({pid})")
        for child in tree.get(pid, []):
            _print(child, depth + 1)

    pids  = set(procs)
    roots = [pid for pid in pids if procs[pid].ppid not in pids]
    for r in sorted(roots)[:5]:
        _print(r)


def cmd_monitor(monitor, db, interval):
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


def demo_alerts():
    """Launch dashboard with simulated attack — no ptrace needed."""
    import queue, time
    from PyQt6.QtWidgets import QApplication
    from PyQt6.QtCore import QTimer
    from gui.main_window import MainWindow
    from tracer.syscall_event import SyscallEvent
    from analyzer.engine import BehavioralEngine
    from gui.widgets.alerts_panel import AlertItem

    app = QApplication(sys.argv)
    win = MainWindow()
    win.show()

    eq     = queue.Queue()
    engine = BehavioralEngine(eq)

    def _check_alerts():
        while not engine.alert_queue.empty():
            alert = engine.alert_queue.get()
            win._alerts.add_alert(AlertItem(
                pid=alert.pid, name="python3 (simulated)",
                rule=alert.rule_name, severity=alert.severity,
                score=alert.score, timestamp=alert.timestamp,
            ))
            win._proc_table.set_threat_score(alert.pid, alert.score)
            win._tabs.setCurrentIndex(3)
            logger.info("Alert shown: %s", alert.rule_name)

    alert_timer = QTimer()
    alert_timer.timeout.connect(_check_alerts)
    alert_timer.start(200)

    threading.Thread(target=engine.run, daemon=True).start()

    def _inject():
        time.sleep(3)
        logger.info("Injecting reverse shell simulation...")
        for syscall_name in ["socket", "connect", "dup2", "execve"]:
            evt = SyscallEvent(
                pid=9999, tid=9999, syscall_num=41,
                syscall_name=syscall_name, args_raw=[],
                args_decoded=f"{syscall_name}()",
                return_value=0, direction="ENTER"
            )
            eq.put(evt)
            time.sleep(0.2)
        logger.info("Simulation complete — check Alerts tab")

    threading.Thread(target=_inject, daemon=True).start()
    sys.exit(app.exec())


def main():
    parser = argparse.ArgumentParser(description="SentinelTrace v1.0")
    parser.add_argument("--list",     action="store_true")
    parser.add_argument("--tree",     action="store_true")
    parser.add_argument("--monitor",  action="store_true")
    parser.add_argument("--gui",      action="store_true", help="Launch dashboard")
    parser.add_argument("--demo",     action="store_true", help="Demo with simulated attack")
    parser.add_argument("--pid",      type=int)
    parser.add_argument("--interval", type=float, default=1.0)
    parser.add_argument("--db",       default="sentineltrace.db")
    args = parser.parse_args()

    logger.info("SentinelTrace v1.0 — started")

    if args.gui:
        from PyQt6.QtWidgets import QApplication
        from gui.main_window import MainWindow
        app = QApplication(sys.argv)
        win = MainWindow()
        win.show()
        sys.exit(app.exec())

    if args.demo:
        demo_alerts()
        return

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
