# gui/widgets/timeline.py
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout,
                              QLabel, QPushButton)
from PyQt6.QtCore import Qt
from datetime import datetime
import pyqtgraph as pg
import time


_CAT_COLORS = {
    "network":  (100, 149, 237),
    "file":     (80,  200, 120),
    "process":  (255, 165,   0),
    "memory":   (220,  80,  80),
    "security": (220,  80, 220),
    "other":    (150, 150, 150),
}


class TimelineView(QWidget):
    def __init__(self):
        super().__init__()
        self._events = []
        self._start  = time.time()

        self._plot = pg.PlotWidget()
        self._plot.setBackground("#1e1e2e")
        self._plot.setLabel("left",   "PID")
        self._plot.setLabel("bottom", "Time (s)")
        self._plot.showGrid(x=True, y=True)

        btn_clear = QPushButton("Clear Timeline")
        btn_clear.clicked.connect(self._clear)

        bar = QHBoxLayout()
        bar.addWidget(QLabel("Process Event Timeline"))
        bar.addStretch()
        bar.addWidget(btn_clear)

        layout = QVBoxLayout(self)
        layout.addLayout(bar)
        layout.addWidget(self._plot)

    def add_event(self, evt):
        from tracer.syscall_table import get_syscall_category
        t   = time.time() - self._start
        cat = get_syscall_category(evt.syscall_num)
        r, g, b = _CAT_COLORS.get(cat, (150, 150, 150))
        self._events.append((t, evt.pid, r, g, b, evt.syscall_name))
        self._redraw()

    def add_alert(self, pid, rule_name):
        t = time.time() - self._start
        self._events.append((t, pid, 220, 60, 60, f"ALERT:{rule_name}"))
        self._redraw()

    def _redraw(self):
        if not self._events:
            return
        self._plot.clear()
        for cat, color in _CAT_COLORS.items():
            pts = [(e[0], e[1]) for e in self._events
                   if (e[2], e[3], e[4]) == color]
            if pts:
                xs = [p[0] for p in pts]
                ys = [p[1] for p in pts]
                scatter = pg.ScatterPlotItem(
                    x=xs, y=ys, size=6,
                    brush=pg.mkBrush(*color, 180)
                )
                self._plot.addItem(scatter)

    def _clear(self):
        self._events.clear()
        self._plot.clear()
        self._start = time.time()
