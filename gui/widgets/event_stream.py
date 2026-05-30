# gui/widgets/event_stream.py
from PyQt6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QPlainTextEdit
from PyQt6.QtGui import QFont, QColor, QTextCharFormat, QTextCursor
from PyQt6.QtCore import Qt

_CAT_COLORS = {
    "network": QColor(100, 149, 237),
    "file":    QColor(80,  200, 120),
    "process": QColor(255, 165,  0),
    "memory":  QColor(220,  80,  80),
    "security":QColor(220,  80, 220),
}
_DEFAULT_COLOR = QColor(200, 200, 200)
MAX_LINES = 10_000


class EventStream(QWidget):
    def __init__(self):
        super().__init__()
        self._paused = False
        self._buffer = []

        self._text = QPlainTextEdit()
        self._text.setReadOnly(True)
        self._text.setFont(QFont("Courier New", 9))
        self._text.setMaximumBlockCount(MAX_LINES)

        btn_clear  = QPushButton("Clear")
        btn_pause  = QPushButton("Pause")
        btn_clear.clicked.connect(self._text.clear)
        btn_pause.clicked.connect(lambda: self._toggle_pause(btn_pause))

        bar = QHBoxLayout()
        bar.addWidget(btn_pause)
        bar.addWidget(btn_clear)
        bar.addStretch()

        layout = QVBoxLayout(self)
        layout.addLayout(bar)
        layout.addWidget(self._text)

    def append_event(self, evt):
        from tracer.syscall_table import get_syscall_category
        if self._paused:
            return

        cat   = get_syscall_category(evt.syscall_num)
        color = _CAT_COLORS.get(cat, _DEFAULT_COLOR)
        line  = str(evt)

        fmt = QTextCharFormat()
        fmt.setForeground(color)

        cursor = self._text.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(line + "\n", fmt)
        self._text.setTextCursor(cursor)
        self._text.ensureCursorVisible()

    def _toggle_pause(self, btn):
        self._paused = not self._paused
        btn.setText("Resume" if self._paused else "Pause")
