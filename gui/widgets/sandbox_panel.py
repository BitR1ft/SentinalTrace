# gui/widgets/sandbox_panel.py
import threading
import logging
from PyQt6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout,
                              QLabel, QPushButton, QComboBox,
                              QLineEdit, QTextEdit, QGroupBox)
from PyQt6.QtCore import pyqtSignal

logger = logging.getLogger(__name__)


class SandboxPanel(QWidget):
    process_launched = pyqtSignal(int)   # emits PID of sandboxed process

    def __init__(self):
        super().__init__()
        self._procs = []
        self._build_ui()

    def _build_ui(self):
        # Command input
        self._cmd_input = QLineEdit()
        self._cmd_input.setPlaceholderText(
            "Command to sandbox (e.g. python3 /tmp/test.py)")

        # Policy selector
        self._policy = QComboBox()
        self._policy.addItems(["restrictive", "permissive", "strict"])

        # Launch button
        btn_launch = QPushButton("⚡ Launch Sandboxed")
        btn_launch.clicked.connect(self._launch)
        btn_launch.setStyleSheet("background:#313244; color:#cdd6f4; padding:6px;")

        # Output display
        self._output = QTextEdit()
        self._output.setReadOnly(True)
        self._output.setStyleSheet(
            "background:#1e1e2e; color:#cdd6f4; font-family:monospace;")

        # Active processes
        self._proc_label = QLabel("Active sandboxed processes: 0")

        # Layout
        controls = QHBoxLayout()
        controls.addWidget(QLabel("Command:"))
        controls.addWidget(self._cmd_input)
        controls.addWidget(QLabel("Policy:"))
        controls.addWidget(self._policy)
        controls.addWidget(btn_launch)

        group = QGroupBox("Sandbox Launcher")
        group.setLayout(controls)

        layout = QVBoxLayout(self)
        layout.addWidget(group)
        layout.addWidget(self._proc_label)
        layout.addWidget(QLabel("Output:"))
        layout.addWidget(self._output)

    def _launch(self):
        cmd_text = self._cmd_input.text().strip()
        if not cmd_text:
            return

        command = cmd_text.split()
        policy  = self._policy.currentText()

        self._output.append(f"\n[SANDBOX] Launching: {cmd_text}")
        self._output.append(f"[SANDBOX] Policy: {policy}\n")

        def _run():
            try:
                from sandbox.launcher import SandboxLauncher
                launcher = SandboxLauncher(
                    policy_mode=policy,
                    use_namespaces=True,
                    max_mem_mb=256,
                    max_cpu_secs=30,
                )
                stdout, stderr, code = launcher.run_and_wait(command, timeout=30)
                self._output.append(f"[STDOUT]\n{stdout}")
                if stderr:
                    self._output.append(f"[STDERR]\n{stderr}")
                self._output.append(
                    f"[SANDBOX] Exited with code {code}")
            except Exception as e:
                self._output.append(f"[ERROR] {e}")

        threading.Thread(target=_run, daemon=True).start()
        self._proc_label.setText(
            f"Active sandboxed processes: {len(self._procs) + 1}")
