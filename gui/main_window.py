# gui/main_window.py
import logging
from PyQt6.QtWidgets import (QMainWindow, QTabWidget,
                              QStatusBar, QToolBar, QInputDialog)
from PyQt6.QtCore import QTimer
from PyQt6.QtGui import QAction

from gui.widgets.process_table import ProcessTable
from gui.widgets.event_stream   import EventStream
from gui.widgets.process_tree   import ProcessTree
from gui.widgets.alerts_panel   import AlertsPanel, AlertItem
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

    def _build_ui(self):
        self._tabs         = QTabWidget()
        self._proc_table   = ProcessTable()
        self._event_stream = EventStream()
        self._proc_tree    = ProcessTree()
        self._alerts       = AlertsPanel()

        self._tabs.addTab(self._proc_table,   "Processes")
        self._tabs.addTab(self._event_stream, "Event Stream")
        self._tabs.addTab(self._proc_tree,    "Process Tree")
        self._tabs.addTab(self._alerts,       "Alerts")

        self.setCentralWidget(self._tabs)
        self.setStatusBar(QStatusBar())

    def _build_menu(self):
        mb       = self.menuBar()
        file_menu = mb.addMenu("File")
        quit_act  = QAction("Quit", self)
        quit_act.setShortcut("Ctrl+Q")
        quit_act.triggered.connect(self.close)
        file_menu.addAction(quit_act)

        mon_menu = mb.addMenu("Monitor")
        attach   = QAction("Attach to PID…", self)
        attach.setShortcut("Ctrl+A")
        attach.triggered.connect(self._attach_dialog)
        mon_menu.addAction(attach)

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

    def _on_processes_updated(self, processes):
        self._process_count = len(processes)
        self._proc_table.update_processes(processes)
        self._proc_tree.refresh_tree(processes)

    def _on_syscall_event(self, evt):
        self._event_count += 1
        self._event_stream.append_event(evt)
        self._proc_table.increment_syscall_count(evt.pid)

    def _on_alert(self, alert):
        """Called directly via signal when engine fires an alert."""
        self._alerts.add_alert(AlertItem(
            pid       = alert.pid,
            name      = alert.process_name,
            rule      = alert.rule_name,
            severity  = alert.severity,
            score     = alert.score,
            timestamp = alert.timestamp,
        ))
        self._proc_table.set_threat_score(alert.pid, alert.score)
        self._proc_tree.set_threat_score(alert.pid, alert.score)
        # Switch to alerts tab automatically on CRITICAL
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

    def _refresh_status(self):
        self.statusBar().showMessage(
            f"Processes: {self._process_count}  |  "
            f"Events: {self._event_count}  |  "
            f"Tracers: {len(self._tracer_workers)}"
        )

    def inject_demo_event(self, evt):
        self._event_count += 1
        self._event_stream.append_event(evt)

    def closeEvent(self, event):
        self._monitor.stop()
        for w in self._tracer_workers:
            w.stop()
        event.accept()
