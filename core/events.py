# core/events.py
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto


class EventType(Enum):
    PROCESS_STARTED  = auto()
    PROCESS_EXITED   = auto()
    HIGH_CPU         = auto()
    HIGH_MEMORY      = auto()
    FD_LEAK          = auto()


@dataclass
class ProcessEvent:
    type:      EventType
    pid:       int
    name:      str
    timestamp: datetime = field(default_factory=datetime.now)
    data:      dict     = field(default_factory=dict)

    def __str__(self):
        ts = self.timestamp.strftime("%H:%M:%S.%f")[:-3]
        return f"[{ts}] {self.type.name:20s} pid={self.pid:<6} name={self.name}"
