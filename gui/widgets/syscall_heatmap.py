# gui/widgets/syscall_heatmap.py
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout,
                              QComboBox, QPushButton, QLabel)
from PyQt6.QtCore import QTimer
import pyqtgraph as pg
from collections import defaultdict


_CAT_COLORS = {
    "file":     (80,  200, 120),
    "network":  (100, 149, 237),
    "process":  (255, 165,   0),
    "memory":   (220,  80,  80),
    "security": (220,  80, 220),
    "other":    (150, 150, 150),
}


class SyscallHeatmap(QWidget):
    def __init__(self):
        super().__init__()
        self._counts:  defaultdict = defaultdict(int)
        self._filter_pid = None

        self._plot = pg.PlotWidget()
        self._plot.setBackground("#1e1e2e")
        self._plot.setLabel("left",   "Call Count")
        self._plot.setLabel("bottom", "Syscall")
        self._plot.showGrid(y=True)

        self._bar_item = pg.BarGraphItem(x=[], height=[], width=0.6)
        self._plot.addItem(self._bar_item)

        self._combo  = QComboBox()
        self._combo.addItem("All Processes")
        btn_reset    = QPushButton("Reset Counts")
        btn_reset.clicked.connect(self._reset)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Filter:"))
        bar.addWidget(self._combo)
        bar.addStretch()
        bar.addWidget(btn_reset)

        layout = QVBoxLayout(self)
        layout.addLayout(bar)
        layout.addWidget(self._plot)

        self._timer = QTimer()
        self._timer.timeout.connect(self._refresh_chart)
        self._timer.start(5000)

    def add_event(self, evt):
        key = (self._filter_pid, evt.syscall_name) if self._filter_pid else evt.syscall_name
        self._counts[evt.syscall_name] += 1

    def _refresh_chart(self):
        from tracer.syscall_table import get_syscall_category
        if not self._counts:
            return

        top = sorted(self._counts.items(), key=lambda x: x[1], reverse=True)[:20]
        names  = [t[0] for t in top]
        values = [t[1] for t in top]
        colors = []
        for name in names:
            from tracer.syscall_table import SYSCALL_NAME_TO_NUM
            num = SYSCALL_NAME_TO_NUM.get(name, -1)
            cat = get_syscall_category(num)
            r, g, b = _CAT_COLORS.get(cat, (150, 150, 150))
            colors.append((r, g, b, 200))

        x = list(range(len(names)))
        self._bar_item.setOpts(
            x=x, height=values, width=0.6,
            brushes=[pg.mkBrush(*c) for c in colors]
        )
        ax = self._plot.getAxis("bottom")
        ax.setTicks([list(zip(x, names))])

    def _reset(self):
        self._counts.clear()
        self._bar_item.setOpts(x=[], height=[])
