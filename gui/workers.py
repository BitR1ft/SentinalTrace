# gui/workers.py
import logging
import queue
import threading
from PyQt6.QtCore import QThread, pyqtSignal
from core.process_monitor import ProcessMonitor

logger = logging.getLogger(__name__)


class MonitorWorker(QThread):
    processes_updated = pyqtSignal(dict)
    event_emitted     = pyqtSignal(object)

    def __init__(self, poll_interval=1.0):
        super().__init__()
        self.monitor = ProcessMonitor(poll_interval=poll_interval)
        self.monitor.add_callback(self.event_emitted.emit)

    def run(self):
        while not self.isInterruptionRequested():
            self.monitor.refresh()
            self.processes_updated.emit(self.monitor.get_processes())
            self.msleep(1000)

    def stop(self):
        self.requestInterruption()
        self.wait()


class TracerWorker(QThread):
    syscall_event = pyqtSignal(object)
    alert_ready   = pyqtSignal(object)

    def __init__(self, pid: int, filter_syscalls=None):
        super().__init__()
        self.pid             = pid
        self.filter_syscalls = filter_syscalls
        self._tracer         = None
        self._engine         = None
        self._stopped        = False

    def run(self):
        from tracer.ptrace_engine import SyscallTracer
        from analyzer.engine import BehavioralEngine

        # Separate queue so engine and GUI both get events
        self._gui_queue    = queue.Queue()
        self._engine_queue = queue.Queue()

        self._tracer = SyscallTracer(filter_syscalls=self.filter_syscalls)
        try:
            self._tracer.attach(self.pid)
        except OSError as e:
            logger.error("Cannot attach to PID %d: %s", self.pid, e)
            return

        self._engine = BehavioralEngine(self._engine_queue)

        # Engine thread
        engine_t = threading.Thread(target=self._engine.run, daemon=True)
        engine_t.start()

        # Alert forwarder thread
        def _alert_fwd():
            while not self._stopped:
                try:
                    alert = self._engine.alert_queue.get(timeout=0.5)
                    self.alert_ready.emit(alert)
                except queue.Empty:
                    continue
        threading.Thread(target=_alert_fwd, daemon=True).start()

        # Event distributor — sends to both engine and GUI
        def _distributor():
            while not self._stopped:
                try:
                    evt = self._tracer.event_queue.get(timeout=0.5)
                    self._engine_queue.put(evt)
                    self.syscall_event.emit(evt)
                except queue.Empty:
                    continue
        threading.Thread(target=_distributor, daemon=True).start()

        # Block here running the tracer
        self._tracer.run()
        self._stopped = True
        self._engine.stop()

    def get_engine(self):
        return self._engine

    def stop(self):
        self._stopped = True
        if self._tracer:
            self._tracer.stop()
        self.requestInterruption()
        self.wait()
