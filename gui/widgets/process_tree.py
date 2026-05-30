# gui/widgets/process_tree.py
from PyQt6.QtWidgets import QTreeWidget, QTreeWidgetItem
from PyQt6.QtGui import QColor
from PyQt6.QtCore import Qt


class ProcessTree(QTreeWidget):
    def __init__(self):
        super().__init__()
        self.setHeaderLabels(["Process", "PID", "Threat"])
        self.setColumnWidth(0, 250)
        self._threat_scores: dict[int, float] = {}

    def refresh_tree(self, processes: dict):
        expanded = set()
        root = self.invisibleRootItem()
        for i in range(root.childCount()):
            item = root.child(i)
            if item.isExpanded():
                try:
                    expanded.add(int(item.text(1)))
                except ValueError:
                    pass

        self.clear()
        if not processes:
            return

        tree: dict[int, list] = {}
        for pi in processes.values():
            tree.setdefault(pi.ppid, []).append(pi.pid)

        all_pids  = set(processes)
        root_pids = [pid for pid in all_pids
                     if processes[pid].ppid not in all_pids]

        def _add(parent_item, pid, depth=0):
            if depth > 10 or pid not in processes:
                return
            pi    = processes[pid]
            score = self._threat_scores.get(pid, 0)
            item  = QTreeWidgetItem(parent_item,
                                    [pi.name, str(pid), f"{score:.0f}"])
            color = (QColor(255, 180, 180) if score >= 70 else
                     QColor(255, 220, 150) if score >= 40 else
                     None)
            if color:
                for col in range(3):
                    item.setBackground(col, color)
            if pid in expanded:
                item.setExpanded(True)
            for child_pid in tree.get(pid, []):
                _add(item, child_pid, depth + 1)

        for rpid in sorted(root_pids)[:50]:
            _add(self.invisibleRootItem(), rpid)

    def set_threat_score(self, pid: int, score: float):
        self._threat_scores[pid] = score
