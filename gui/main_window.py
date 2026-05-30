# gui/main_window.py
import logging
import threading
from PyQt6.QtWidgets import (QMainWindow, QTabWidget, QStatusBar,
                              QToolBar, QInputDialog, QFileDialog,
                              QMessageBox)
from PyQt6.QtCore import QTimer
from PyQt6.QtGui import QAction

from gui.widgets.process_table  import ProcessTable
from gui.widgets.event_stream   import EventStream
from gui.widgets.process_tree   import ProcessTree
from gui.widgets.alerts_panel   import AlertsPanel, AlertItem
from gui.widgets.syscall_heatmap import SyscallHeatmap
from gui.widgets.timeline       import TimelineView
from gui.workers                import MonitorWorker, TracerWorker

logger = logging.getLogger(__name__)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SentinelTrace v1.0")
        self.setMinimumSize(1280, 800)

        self._tracer_workers = []
        self._process_count  = 0
        self._event_count    = 0

        self._monitor = MonitorWorker()
        self._monitor.processes_updated.connect(self._on_processes_updated)
        self._monitor.start()

        self._build_ui()
        self._build_menu()
        self._build_toolbar()

        self._timer = QTimer()
        self._timer.timeout.connect(self._refresh_status)
        self._timer.start(1000)

        # Load custom YAML rules at startup
        try:
            from analyzer.rule_loader import load_rules_from_directory
            from analyzer.rules import RULE_REGISTRY
            custom = load_rules_from_directory("rules")
            RULE_REGISTRY.extend(custom)
            logger.info("Loaded %d custom rules", len(custom))
        except Exception as e:
            logger.warning("Could not load custom rules: %s", e)

    def _build_ui(self):
        self._tabs         = QTabWidget()
        self._proc_table   = ProcessTable()
        self._event_stream = EventStream()
        self._proc_tree    = ProcessTree()
        self._alerts       = AlertsPanel()
        self._heatmap      = SyscallHeatmap()
        self._timeline     = TimelineView()

        self._tabs.addTab(self._proc_table,   "Processes")
        self._tabs.addTab(self._event_stream, "Event Stream")
        self._tabs.addTab(self._proc_tree,    "Process Tree")
        self._tabs.addTab(self._alerts,       "Alerts")
        self._tabs.addTab(self._heatmap,      "Heatmap")
        self._tabs.addTab(self._timeline,     "Timeline")

        self.setCentralWidget(self._tabs)
        self.setStatusBar(QStatusBar())

    def _build_menu(self):
        mb        = self.menuBar()
        file_menu = mb.addMenu("File")

        quit_act = QAction("Quit", self)
        quit_act.setShortcut("Ctrl+Q")
        quit_act.triggered.connect(self.close)
        file_menu.addAction(quit_act)

        replay_act = QAction("Open Replay Session…", self)
        replay_act.triggered.connect(self._open_replay)
        file_menu.addAction(replay_act)

        report_act = QAction("Generate Report…", self)
        report_act.triggered.connect(self._generate_report)
        file_menu.addAction(report_act)

        mon_menu   = mb.addMenu("Monitor")
        attach_act = QAction("Attach to PID…", self)
        attach_act.setShortcut("Ctrl+A")
        attach_act.triggered.connect(self._attach_dialog)
        mon_menu.addAction(attach_act)

        rules_act = QAction("Reload Rules", self)
        rules_act.triggered.connect(self._reload_rules)
        mon_menu.addAction(rules_act)

    def _build_toolbar(self):
        tb     = QToolBar("Main")
        self.addToolBar(tb)
        start  = QAction("▶ Start Monitor", self)
        stop   = QAction("■ Stop Monitor",  self)
        attach = QAction("⊕ Attach PID",    self)
        start.triggered.connect(self._monitor.start)
        stop.triggered.connect(self._monitor.stop)
        attach.triggered.connect(self._attach_dialog)
        tb.addAction(start)
        tb.addAction(stop)
        tb.addSeparator()
        tb.addAction(attach)

    # ------------------------------------------------------------------ #
    #  Slots                                                               #
    # ------------------------------------------------------------------ #

    def _on_processes_updated(self, processes):
        self._process_count = len(processes)
        self._proc_table.update_processes(processes)
        self._proc_tree.refresh_tree(processes)

    def _on_syscall_event(self, evt):
        self._event_count += 1
        self._event_stream.append_event(evt)
        self._proc_table.increment_syscall_count(evt.pid)
        self._heatmap.add_event(evt)
        self._timeline.add_event(evt)

    def _on_alert(self, alert):
        self._alerts.add_alert(AlertItem(
            pid=alert.pid, name=alert.process_name,
            rule=alert.rule_name, severity=alert.severity,
            score=alert.score, timestamp=alert.timestamp,
        ))
        self._proc_table.set_threat_score(alert.pid, alert.score)
        self._proc_tree.set_threat_score(alert.pid, alert.score)
        self._timeline.add_alert(alert.pid, alert.rule_name)
        if alert.severity == "CRITICAL":
            self._tabs.setCurrentIndex(3)

    def _attach_dialog(self):
        pid, ok = QInputDialog.getInt(
            self, "Attach Tracer", "Enter PID to trace:", min=1)
        if ok and pid:
            self._start_tracer(pid)

    def _start_tracer(self, pid: int):
        worker = TracerWorker(pid)
        worker.syscall_event.connect(self._on_syscall_event)
        worker.alert_ready.connect(self._on_alert)
        worker.start()
        self._tracer_workers.append(worker)
        logger.info("Tracer started for PID %d", pid)

    def _open_replay(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Open Session Database", "", "SQLite DB (*.db)")
        if not path:
            return
        from core.replay import ForensicReplay
        replay = ForensicReplay(path)

        def _on_replay_event(evt):
            self._event_count += 1

        replay.add_callback(_on_replay_event)
        t = threading.Thread(target=replay.run, daemon=True)
        t.start()
        QMessageBox.information(self, "Replay",
            f"Replaying session from:\n{path}")

    def _generate_report(self):
        from db.database import DatabaseManager
        from core.report import ReportGenerator
        db   = DatabaseManager()
        rg   = ReportGenerator(db)
        path = rg.generate_html("sentineltrace_report.html")
        QMessageBox.information(self, "Report Generated",
            f"Report saved to:\n{path}")

    def _reload_rules(self):
        from analyzer.rule_loader import reload_all_rules
        count = reload_all_rules("rules")
        QMessageBox.information(self, "Rules Reloaded",
            f"Loaded {count} custom rules from rules/ directory")

    def _refresh_status(self):
        self.statusBar().showMessage(
            f"Processes: {self._process_count}  |  "
            f"Events: {self._event_count}  |  "
            f"Tracers: {len(self._tracer_workers)}"
        )

    def closeEvent(self, event):
        self._monitor.stop()
        for w in self._tracer_workers:
            w.stop()
        event.accept()


def _patch_sandbox(win):
    from gui.widgets.sandbox_panel import SandboxPanel
    win._sandbox = SandboxPanel()
    win._tabs.addTab(win._sandbox, "Sandbox")

# Auto-patch on import
import gui.main_window as _mw
_orig = _mw.MainWindow.__init__
def _new(self):
    _orig(self)
    _patch_sandbox(self)
_mw.MainWindow.__init__ = _new
