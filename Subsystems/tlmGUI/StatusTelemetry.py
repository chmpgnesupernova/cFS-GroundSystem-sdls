#!/usr/bin/env python3
"""STATUS: one button per app that sends a status telemetry packet.

Opened from the Telemetry System main page ("STATUS"). Each button opens that app's status
window, a GenericTelemetry page with the app's definition file, the same way the Telemetry
System opens its pages. Next to each button: how many status packets came since this
window opened.

Only apps with a status packet are listed (STATUS_APPS):
    MISSION APP   0x08D3 APP_STATUS (answer to its GET_APP_STATUS command, msn-app-status-tlm.txt)
SCH_LAB sends no telemetry of its own (only HK requests and TO_LAB ADD_PKT), so it is not here.
"""

import argparse
import shlex
import subprocess
import sys
from pathlib import Path

import zmq
from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import QApplication, QDialog, QGridLayout, QHBoxLayout, QLabel, QPushButton, QVBoxLayout

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import gs_instance  # noqa: E402

ROOTDIR = Path(__file__).resolve().parent

# button, status packet MID, page class, definition file
STATUS_APPS = [
    ("MISSION APP", 0x08D3, "GenericTelemetry.py", "msn-app-status-tlm.txt"),
]


def topic(mid):
    """zmq topic RoutingService publishes this MID on (GenericTelemetry uses the same)."""
    return f"GroundSystem.Spacecraft1.TelemetryPackets.{hex(mid)}"


def launch_args(name, mid, page, def_file, endian="L", sub="GroundSystem"):
    """The command line the Telemetry System would use for this page."""
    base = sub.split(".", 1)[0] or "GroundSystem"
    return shlex.split(f'python3 {ROOTDIR}/{page} --title="{name} STATUS" --appid={hex(mid)} '
                       f'--port={mid + 10000} --file={def_file} --endian={endian} --sub={base}.{hex(mid)}')


class StatusCounter(QThread):
    """zmq subscriber: emits the MID of each status packet."""

    packet = pyqtSignal(int)

    def __init__(self, mids):
        super().__init__()
        self.runs = True
        self.context = zmq.Context()
        self.subscriber = self.context.socket(zmq.SUB)
        self.subscriber.connect(gs_instance.ipc_address())
        for mid in mids:
            self.subscriber.setsockopt_string(zmq.SUBSCRIBE, topic(mid))

    def run(self):
        while self.runs:
            if self.subscriber.poll(200):
                _, datagram = self.subscriber.recv_multipart()
                if len(datagram) >= 2:
                    self.packet.emit(int.from_bytes(datagram[:2], "big"))


class StatusTelemetry(QDialog):

    def __init__(self, endian="L", sub="GroundSystem", listen=True, launch=subprocess.Popen, parent=None):
        super().__init__(parent)
        self.endian, self.sub, self.launch = endian, sub, launch
        self.counts = {mid: 0 for _, mid, _, _ in STATUS_APPS}
        self.setWindowTitle(gs_instance.title("STATUS"))
        self.resize(360, 80 + 40 * len(STATUS_APPS))

        grid = QGridLayout()
        grid.addWidget(QLabel("App"), 0, 0)
        grid.addWidget(QLabel("Status packets"), 0, 1)
        self.buttons, self.labels = {}, {}
        for row, (name, mid, page, def_file) in enumerate(STATUS_APPS, start=1):
            button = QPushButton(name)
            button.setAutoDefault(False)
            button.setToolTip(f"Open the {name} status window ({hex(mid)})")
            button.clicked.connect(lambda _=False, a=(name, mid, page, def_file): self.open_app(*a))
            label = QLabel("0")
            grid.addWidget(button, row, 0)
            grid.addWidget(label, row, 1)
            self.buttons[name], self.labels[mid] = button, label

        self.btn_close = QPushButton("Close")
        self.btn_close.setAutoDefault(False)
        self.btn_close.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)

        layout = QVBoxLayout(self)
        layout.addLayout(grid)
        layout.addStretch(1)
        layout.addLayout(bottom)

        self.thread = None
        if listen:
            self.thread = StatusCounter(list(self.counts))
            self.thread.packet.connect(self.count)
            self.thread.start()

    def open_app(self, name, mid, page, def_file):
        args = launch_args(name, mid, page, def_file, self.endian, self.sub)
        self.launch(args)
        return args

    def count(self, mid):
        if mid in self.counts:
            self.counts[mid] += 1
            self.labels[mid].setText(str(self.counts[mid]))

    def closeEvent(self, event):  # noqa: N802 - Qt name
        if self.thread is not None:
            self.thread.runs = False
            self.thread.wait(2000)
        super().closeEvent(event)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="STATUS")
    parser.add_argument("--sub", default="GroundSystem")
    parser.add_argument("--endian", default="L")
    args, _ = parser.parse_known_args(argv)  # the Telemetry System also passes --title, --appid, ...
    return args


if __name__ == "__main__":
    args = parse_args()
    app = QApplication(sys.argv)
    page = StatusTelemetry(args.endian, args.sub)
    page.show()
    page.raise_()
    sys.exit(app.exec_())
