# analyzer/engine.py
import logging
import queue
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime

from tracer.syscall_event import SyscallEvent
from analyzer.rules import RULE_REGISTRY, ThreatAlert

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
WINDOW_SIZE    = 100
SCORE_CAP      = 100.0
SCORE_DECAY    = 5.0          # points per minute
COOLDOWN_SECS  = 30           # suppress same rule for same pid


@dataclass
class AnalysisContext:
    pid:           int
    process_name:  str
    event_window:  deque = field(default_factory=lambda: deque(maxlen=WINDOW_SIZE))
    threat_score:  float = 0.0
    triggered_rules: dict = field(default_factory=dict)  # rule_name → last_fired
    last_decay:    float  = field(default_factory=time.time)

    def decay_score(self):
        now     = time.time()
        elapsed = (now - self.last_decay) / 60.0   # minutes
        if elapsed > 0:
            self.threat_score  = max(0, self.threat_score - SCORE_DECAY * elapsed)
            self.last_decay    = now

    @property
    def severity(self) -> str:
        if self.threat_score >= 70: return "CRITICAL"
        if self.threat_score >= 50: return "HIGH"
        if self.threat_score >= 30: return "MEDIUM"
        if self.threat_score >= 10: return "LOW"
        return "SAFE"


class BehavioralEngine:
    def __init__(self, syscall_queue: queue.Queue):
        self._input_queue  = syscall_queue
        self.alert_queue:  queue.Queue[ThreatAlert] = queue.Queue()
        self._contexts:    dict[int, AnalysisContext] = {}
        self._running      = False
        self._lock         = threading.Lock()

    def get_threat_score(self, pid: int) -> float:
        ctx = self._contexts.get(pid)
        return ctx.threat_score if ctx else 0.0

    def get_all_scores(self) -> dict[int, float]:
        with self._lock:
            return {pid: ctx.threat_score
                    for pid, ctx in self._contexts.items()}

    def stop(self):
        self._running = False

    def run(self):
        """Consume syscall events and run detection. Call from a thread."""
        self._running = True
        while self._running:
            try:
                evt: SyscallEvent = self._input_queue.get(timeout=0.5)
            except queue.Empty:
                self._decay_all()
                continue

            with self._lock:
                if evt.pid not in self._contexts:
                    self._contexts[evt.pid] = AnalysisContext(
                        pid=evt.pid, process_name=evt.syscall_name)

                ctx = self._contexts[evt.pid]
                ctx.event_window.append(evt)
                ctx.decay_score()

                for rule in RULE_REGISTRY:
                    # Cooldown check
                    last = ctx.triggered_rules.get(rule.name, 0)
                    if time.time() - last < COOLDOWN_SECS:
                        continue

                    if rule.match(ctx.event_window):
                        ctx.threat_score = min(SCORE_CAP,
                                               ctx.threat_score + rule.score)
                        ctx.triggered_rules[rule.name] = time.time()

                        alert = ThreatAlert(
                            pid              = evt.pid,
                            process_name     = ctx.process_name,
                            rule_name        = rule.name,
                            severity         = rule.severity,
                            score            = ctx.threat_score,
                            matched_sequence = list(ctx.event_window)[-10:],
                            description      = rule.description,
                        )
                        self.alert_queue.put(alert)
                        logger.warning("ALERT [%s] PID %d — %s (score=%.0f)",
                                       rule.severity, evt.pid,
                                       rule.name, ctx.threat_score)

    def _decay_all(self):
        with self._lock:
            for ctx in self._contexts.values():
                ctx.decay_score()
