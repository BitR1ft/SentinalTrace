# gui/workers.py
import logging
from PyQt6.QtCore import QThread, pyqtSignal
from core.process_monitor import ProcessMonitor, ProcessInfo
from core.events import ProcessEvent

logger = logging.getLogger(__name__)


class MonitorWorker(QThread):
    processes_updated = pyqtSignal(dict)   # {pid: ProcessInfo}
    event_emitted     = pyqtSignal(object) # ProcessEvent

    def __init__(self, poll_interval=1.0):
        super().__init__()
        self.monitor = ProcessMonitor(poll_interval=poll_interval)
        self.monitor.add_callback(self.event_emitted.emit)

    def run(self):
        self.monitor.poll_interval = 1.0
        while not self.isInterruptionRequested():
            self.monitor.refresh()
            self.processes_updated.emit(self.monitor.get_processes())
            self.msleep(1000)

    def stop(self):
        self.requestInterruption()
        self.wait()


class TracerWorker(QThread):
    syscall_event = pyqtSignal(object)  # SyscallEvent

    def __init__(self, pid: int, filter_syscalls=None):
        super().__init__()
        self.pid = pid
        self.filter_syscalls = filter_syscalls
        self._tracer = None

    def run(self):
        from tracer.ptrace_engine import SyscallTracer
        self._tracer = SyscallTracer(filter_syscalls=self.filter_syscalls)
        try:
            self._tracer.attach(self.pid)
        except OSError as e:
            logger.error("Cannot attach to PID %d: %s", self.pid, e)
            return

        self._tracer.run()

        # Drain remaining events
        while not self._tracer.event_queue.empty():
            self.syscall_event.emit(self._tracer.event_queue.get())

    def stop(self):
        if self._tracer:
            self._tracer.stop()
        self.requestInterruption()
        self.wait()
