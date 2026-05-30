# gui/widgets/alerts_panel.py
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout,
                              QListWidget, QListWidgetItem, QLabel, QPushButton)
from PyQt6.QtGui import QColor
from PyQt6.QtCore import Qt
from dataclasses import dataclass
from datetime import datetime


@dataclass
class AlertItem:
    pid:       int
    name:      str
    rule:      str
    severity:  str
    score:     float
    timestamp: datetime


_SEV_COLORS = {
    "CRITICAL": QColor(200,  60,  60),
    "HIGH":     QColor(220, 130,  40),
    "MEDIUM":   QColor(200, 180,  40),
    "LOW":      QColor(150, 150, 150),
}


class AlertsPanel(QWidget):
    def __init__(self):
        super().__init__()
        self._alerts: list[AlertItem] = []

        self._summary = QLabel("No alerts")
        self._list    = QListWidget()
        btn_clear     = QPushButton("Clear Alerts")
        btn_clear.clicked.connect(self._clear)

        bar = QHBoxLayout()
        bar.addWidget(self._summary)
        bar.addStretch()
        bar.addWidget(btn_clear)

        layout = QVBoxLayout(self)
        layout.addLayout(bar)
        layout.addWidget(self._list)

    def add_alert(self, alert: AlertItem):
        self._alerts.append(alert)
        ts   = alert.timestamp.strftime("%H:%M:%S")
        text = (f"[{alert.severity}] PID {alert.pid} ({alert.name}) "
                f"— {alert.rule} — score {alert.score:.0f} — {ts}")
        item = QListWidgetItem(text)
        color = _SEV_COLORS.get(alert.severity, QColor(150, 150, 150))
        item.setForeground(color)
        self._list.addItem(item)
        self._list.scrollToBottom()
        self._update_summary()

    def _clear(self):
        self._alerts.clear()
        self._list.clear()
        self._summary.setText("No alerts")

    def _update_summary(self):
        counts = {}
        for a in self._alerts:
            counts[a.severity] = counts.get(a.severity, 0) + 1
        parts = [f"Total: {len(self._alerts)}"] + \
                [f"{s}: {n}" for s, n in counts.items()]
        self._summary.setText(" | ".join(parts))
