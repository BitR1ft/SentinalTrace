# gui/widgets/process_table.py
from PyQt6.QtWidgets import QTableWidget, QTableWidgetItem, QHeaderView
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor


COLUMNS = ["PID", "Name", "User", "CPU%", "Memory MB",
           "FDs", "Syscalls/s", "Threat Score", "Status"]

_COLOR_CRITICAL = QColor(255, 180, 180)
_COLOR_HIGH     = QColor(255, 220, 150)
_COLOR_MEDIUM   = QColor(255, 255, 180)
_COLOR_SAFE     = QColor(255, 255, 255)


class ProcessTable(QTableWidget):
    pid_selected = pyqtSignal(int)

    def __init__(self):
        super().__init__(0, len(COLUMNS))
        self.setHorizontalHeaderLabels(COLUMNS)
        self.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.setSelectionBehavior(self.SelectionBehavior.SelectRows)
        self.setEditTriggers(self.EditTrigger.NoEditTriggers)
        self.setSortingEnabled(True)
        self.cellClicked.connect(self._on_cell_clicked)
        self._pid_to_row: dict[int, int] = {}
        self._syscall_counts: dict[int, int] = {}
        self._threat_scores:  dict[int, float] = {}

    def update_processes(self, processes: dict):
        self.setSortingEnabled(False)
        current_pids = set(processes.keys())
        table_pids   = set(self._pid_to_row.keys())

        # Remove exited
        for pid in table_pids - current_pids:
            row = self._pid_to_row.pop(pid, None)
            if row is not None:
                self.removeRow(row)
                # Update row index map
                self._pid_to_row = {
                    p: (r - 1 if r > row else r)
                    for p, r in self._pid_to_row.items()
                }

        for pid, pi in processes.items():
            score = self._threat_scores.get(pid, 0)
            sysc  = self._syscall_counts.get(pid, 0)

            if pid in self._pid_to_row:
                row = self._pid_to_row[pid]
            else:
                row = self.rowCount()
                self.insertRow(row)
                self._pid_to_row[pid] = row

            values = [str(pid), pi.name, pi.user,
                      f"{pi.cpu:.1f}", f"{pi.mem_rss:.1f}",
                      str(pi.fd_count), str(sysc),
                      f"{score:.0f}", pi.status]

            for col, val in enumerate(values):
                item = QTableWidgetItem(val)
                item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                self.setItem(row, col, item)

            # Row colour by threat score
            color = (_COLOR_CRITICAL if score >= 70 else
                     _COLOR_HIGH     if score >= 40 else
                     _COLOR_MEDIUM   if score >= 20 else
                     _COLOR_SAFE)
            for col in range(len(COLUMNS)):
                item = self.item(row, col)
                if item:
                    item.setBackground(color)

        self.setSortingEnabled(True)

    def increment_syscall_count(self, pid: int):
        self._syscall_counts[pid] = self._syscall_counts.get(pid, 0) + 1

    def set_threat_score(self, pid: int, score: float):
        self._threat_scores[pid] = score

    def _on_cell_clicked(self, row, col):
        item = self.item(row, 0)
        if item:
            self.pid_selected.emit(int(item.text()))
