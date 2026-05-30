# analyzer/rules.py
from dataclasses import dataclass, field
from collections import deque
from datetime import datetime
from tracer.syscall_event import SyscallEvent


@dataclass
class ThreatAlert:
    pid:              int
    process_name:     str
    rule_name:        str
    severity:         str
    score:            float
    matched_sequence: list
    description:      str
    timestamp:        datetime = field(default_factory=datetime.now)


class DetectionRule:
    def __init__(self, name, description, severity, score):
        self.name        = name
        self.description = description
        self.severity    = severity
        self.score       = score

    def match(self, window: deque) -> bool:
        raise NotImplementedError


class SequenceRule(DetectionRule):
    def __init__(self, name, description, severity, score,
                 sequence: list, max_gap: int = 20):
        super().__init__(name, description, severity, score)
        self.sequence = sequence
        self.max_gap  = max_gap

    def match(self, window: deque) -> bool:
        events = list(window)
        idx    = 0
        for syscall in self.sequence:
            found = False
            for i in range(idx, min(idx + self.max_gap, len(events))):
                if events[i].syscall_name == syscall:
                    idx   = i + 1
                    found = True
                    break
            if not found:
                return False
        return True


class FrequencyRule(DetectionRule):
    def __init__(self, name, description, severity, score,
                 syscalls: list, threshold: int, window_size: int = 50):
        super().__init__(name, description, severity, score)
        self.syscalls    = set(syscalls)
        self.threshold   = threshold
        self.window_size = window_size

    def match(self, window: deque) -> bool:
        recent = list(window)[-self.window_size:]
        count  = sum(1 for e in recent if e.syscall_name in self.syscalls)
        return count >= self.threshold


RULE_REGISTRY = [
    SequenceRule(
        name        = "ReverseShell",
        description = "Process opened socket, connected out, redirected stdio, spawned shell",
        severity    = "CRITICAL",
        score       = 85,
        sequence    = ["socket", "connect", "dup2", "execve"],
        max_gap     = 30,
    ),
    SequenceRule(
        name        = "PrivilegeEscalation",
        description = "Process set UID to 0 then executed a new binary",
        severity    = "HIGH",
        score       = 70,
        sequence    = ["setuid", "execve"],
        max_gap     = 10,
    ),
    SequenceRule(
        name        = "ShellSpawn",
        description = "Process executed a shell binary",
        severity    = "MEDIUM",
        score       = 40,
        sequence    = ["execve"],
        max_gap     = 1,
    ),
    FrequencyRule(
        name        = "RansomwarePattern",
        description = "Mass file open/write/rename/delete operations detected",
        severity    = "HIGH",
        score       = 75,
        syscalls    = ["open", "openat", "write", "rename", "unlink"],
        threshold   = 20,
        window_size = 50,
    ),
    FrequencyRule(
        name        = "MassFileDeletion",
        description = "Large number of file deletions in short period",
        severity    = "HIGH",
        score       = 50,
        syscalls    = ["unlink", "unlinkat"],
        threshold   = 10,
        window_size = 20,
    ),
    SequenceRule(
        name        = "ExecutableMemory",
        description = "Process mapped executable+writable memory",
        severity    = "MEDIUM",
        score       = 30,
        sequence    = ["mmap"],
        max_gap     = 1,
    ),
    SequenceRule(
        name        = "OutboundConnection",
        description = "Process created socket and connected to external host",
        severity    = "LOW",
        score       = 15,
        sequence    = ["socket", "connect"],
        max_gap     = 10,
    ),
]
