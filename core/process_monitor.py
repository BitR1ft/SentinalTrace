# core/process_monitor.py
import time
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

import psutil

from core.events import EventType, ProcessEvent
from core.procfs_reader import read_fd_count

logger = logging.getLogger(__name__)

CPU_THRESHOLD    = 80.0   # percent
MEM_THRESHOLD_MB = 500.0  # megabytes
FD_THRESHOLD     = 500    # open file descriptors


@dataclass
class ProcessInfo:
    pid:        int
    name:       str
    ppid:       int
    cpu:        float
    mem_rss:    float   # MB
    fd_count:   int
    status:     str
    user:       str
    start_time: datetime


class ProcessMonitor:
    def __init__(self, poll_interval: float = 1.0):
        self.poll_interval  = poll_interval
        self._prev_pids:    set[int] = set()
        self._processes:    dict[int, ProcessInfo] = {}
        self._events:       list[ProcessEvent] = []
        self._callbacks:    list[Callable[[ProcessEvent], None]] = []
        self._running       = False

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def add_callback(self, fn: Callable[[ProcessEvent], None]):
        """Register a function to call whenever an event is emitted."""
        self._callbacks.append(fn)

    def refresh(self):
        """Snapshot all running processes and emit change events."""
        current: dict[int, ProcessInfo] = {}

        for proc in psutil.process_iter(
            ["pid", "name", "ppid", "cpu_percent", "memory_info",
             "status", "username", "create_time"]
        ):
            try:
                info = proc.info
                pi = ProcessInfo(
                    pid        = info["pid"],
                    name       = info["name"] or "<unknown>",
                    ppid       = info["ppid"] or 0,
                    cpu        = info["cpu_percent"] or 0.0,
                    mem_rss    = (info["memory_info"].rss / 1_048_576
                                  if info["memory_info"] else 0.0),
                    fd_count   = read_fd_count(info["pid"]),
                    status     = info["status"] or "",
                    user       = info["username"] or "",
                    start_time = datetime.fromtimestamp(info["create_time"] or 0),
                )
                current[pi.pid] = pi

                # Threshold checks
                if pi.cpu > CPU_THRESHOLD:
                    self._emit(EventType.HIGH_CPU, pi)
                if pi.mem_rss > MEM_THRESHOLD_MB:
                    self._emit(EventType.HIGH_MEMORY, pi)
                if pi.fd_count > FD_THRESHOLD:
                    self._emit(EventType.FD_LEAK, pi)

            except (psutil.NoSuchProcess, psutil.AccessDenied,
                    psutil.ZombieProcess):
                continue

        # Detect started / exited
        current_pids = set(current)
        for pid in current_pids - self._prev_pids:
            self._emit(EventType.PROCESS_STARTED, current[pid])
        for pid in self._prev_pids - current_pids:
            # Process gone — use stale info if available
            old = self._processes.get(pid)
            if old:
                self._emit(EventType.PROCESS_EXITED, old)

        self._prev_pids  = current_pids
        self._processes  = current

    def run(self):
        """Blocking poll loop. Call from a thread."""
        self._running = True
        logger.info("ProcessMonitor started (interval=%.1fs)", self.poll_interval)
        while self._running:
            self.refresh()
            time.sleep(self.poll_interval)

    def stop(self):
        self._running = False

    # ------------------------------------------------------------------ #
    #  Process tree helpers                                                #
    # ------------------------------------------------------------------ #

    def get_tree(self) -> dict[int, list[int]]:
        """Return {ppid: [child_pids]} mapping."""
        tree: dict[int, list[int]] = {}
        for pi in self._processes.values():
            tree.setdefault(pi.ppid, []).append(pi.pid)
        return tree

    def get_ancestors(self, pid: int) -> list[int]:
        """Return chain from pid up to PID 1."""
        chain = []
        visited = set()
        while pid and pid not in visited:
            visited.add(pid)
            chain.append(pid)
            pi = self._processes.get(pid)
            pid = pi.ppid if pi else 0
        return chain

    def find_suspicious_chains(self) -> list[str]:
        """Flag server processes that spawned shells."""
        server_names = {"nginx", "apache2", "httpd", "gunicorn", "uvicorn"}
        shell_names  = {"bash", "sh", "zsh", "fish", "dash"}
        flags = []
        for pi in self._processes.values():
            if pi.name.lower() in server_names:
                for child_pid in self.get_tree().get(pi.pid, []):
                    child = self._processes.get(child_pid)
                    if child and child.name.lower() in shell_names:
                        flags.append(
                            f"SUSPICIOUS: {pi.name}({pi.pid}) → {child.name}({child.pid})"
                        )
        return flags

    def get_processes(self) -> dict[int, ProcessInfo]:
        return dict(self._processes)

    # ------------------------------------------------------------------ #
    #  Internal                                                            #
    # ------------------------------------------------------------------ #

    def _emit(self, etype: EventType, pi: ProcessInfo):
        evt = ProcessEvent(type=etype, pid=pi.pid, name=pi.name,
                           data={"cpu": pi.cpu, "mem_rss": pi.mem_rss,
                                 "fd_count": pi.fd_count})
        self._events.append(evt)
        for fn in self._callbacks:
            try:
                fn(evt)
            except Exception:
                logger.exception("Event callback raised an exception")
