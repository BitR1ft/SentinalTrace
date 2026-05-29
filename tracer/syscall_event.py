# tracer/syscall_event.py
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class SyscallEvent:
    pid:          int
    tid:          int
    syscall_num:  int
    syscall_name: str
    args_raw:     list[int]        # raw register values
    args_decoded: str              # human-readable argument string
    return_value: int | None       # None on entry, int on exit
    direction:    str              # "ENTER" or "EXIT"
    timestamp:    datetime = field(default_factory=datetime.now)

    def __str__(self):
        ts = self.timestamp.strftime("%H:%M:%S.%f")[:-3]
        if self.direction == "ENTER":
            return f"[{ts}] PID {self.pid:>5} {self.syscall_name}({self.args_decoded})"
        else:
            return f"[{ts}] PID {self.pid:>5} {self.syscall_name} → {self.return_value}"
