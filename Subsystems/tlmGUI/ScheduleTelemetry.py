#!/usr/bin/env python3
"""Schedule App telemetry: the HK of every app SCH_LAB schedules, and how often it arrives.

SCH_LAB sends no telemetry of its own; a SET_RATE (Command System, Schedule App) shows here as
the app's HK coming at the new rate, or no longer coming after rate 0.

    App          CI_LAB 0x0884, TO_LAB 0x0880, MISSION APP 0x08D0 (lib_sdls/sch_lab.APPS)
    Packets      HK packets since the window opened
    Last         ground time of the last one
    Interval     seconds between the last two (about the rate set with SET_RATE); "no HK for N s"
                 once it is overdue (checked whenever any scheduled HK arrives, e.g. after rate 0)
    Values       the HK fields
    Recent HK    the latest packets, newest first

Opened from the Telemetry System main page ("Schedule App").
"""

import argparse
import sys
import time
from pathlib import Path

import zmq
from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import (QApplication, QDialog, QGridLayout, QGroupBox, QHBoxLayout, QLabel, QPlainTextEdit,
                             QPushButton, QVBoxLayout)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import gs_instance  # noqa: E402
import sch_lab  # noqa: E402

RECENT = 50


def topic(mid):
    """zmq topic RoutingService publishes this MID on (as GenericTelemetry subscribes)."""
    return f"GroundSystem.Spacecraft1.TelemetryPackets.{hex(mid)}"


def format_values(values):
    return ", ".join(f"{k} {v}" for k, v in values.items())


class HkReceiver(QThread):
    packet = pyqtSignal(bytes)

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
                self.packet.emit(datagram)


class ScheduleTelemetry(QDialog):

    def __init__(self, listen=True, clock=time.time, parent=None):
        super().__init__(parent)
        self.clock = clock
        self.count = {a.tlm_mid: 0 for a in sch_lab.APPS}
        self.last = {a.tlm_mid: None for a in sch_lab.APPS}
        self.interval = {a.tlm_mid: None for a in sch_lab.APPS}
        self.recent = []
        self.setWindowTitle(gs_instance.title("Schedule App"))
        self.resize(820, 420)

        grid = QGridLayout()
        for col, head in enumerate(("App", "HK MID", "Default", "Packets", "Last", "Interval", "Values")):
            grid.addWidget(QLabel(f"<b>{head}</b>"), 0, col)
        self.cells = {}
        for row, app in enumerate(sch_lab.APPS, start=1):
            cells = {name: QLabel("-") for name in ("count", "last", "interval", "values")}
            cells["count"].setText("0")
            cells["values"].setWordWrap(True)
            for col, widget in enumerate((QLabel(app.name), QLabel(f"0x{app.tlm_mid:04X}"),
                                          QLabel(f"{app.default_rate} s"), cells["count"], cells["last"],
                                          cells["interval"], cells["values"])):
                grid.addWidget(widget, row, col)
            self.cells[app.tlm_mid] = cells
        table_box = QGroupBox("HK of the scheduled apps (SCH_LAB SET_RATE changes how often it comes)")
        table_box.setLayout(grid)

        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        log_box = QGroupBox(f"Recent HK (last {RECENT}, newest first)")
        log_layout = QVBoxLayout(log_box)
        log_layout.addWidget(self.log)

        self.btn_close = QPushButton("Close")
        self.btn_close.setAutoDefault(False)
        self.btn_close.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)

        layout = QVBoxLayout(self)
        layout.addWidget(table_box)
        layout.addWidget(log_box, 1)
        layout.addLayout(bottom)

        self.thread = None
        if listen:
            self.thread = HkReceiver(list(self.count))
            self.thread.packet.connect(self.handle_packet)
            self.thread.start()

    def handle_packet(self, packet):
        app, values = sch_lab.decode_hk(packet)
        if app is None:
            return
        mid, now = app.tlm_mid, self.clock()
        if self.last[mid] is not None:
            self.interval[mid] = now - self.last[mid]
        self.last[mid] = now
        self.count[mid] += 1
        stamp = time.strftime("%H:%M:%S", time.localtime(now))
        cells = self.cells[mid]
        cells["count"].setText(str(self.count[mid]))
        cells["last"].setText(stamp)
        cells["interval"].setText("-" if self.interval[mid] is None else f"{self.interval[mid]:.1f} s")
        cells["values"].setText(format_values(values))
        self._mark_silent(now)
        self.recent.insert(0, f"{stamp}  {app.name:<11} 0x{mid:04X}  {format_values(values)}")
        del self.recent[RECENT:]
        self.log.setPlainText("\n".join(self.recent))

    def _mark_silent(self, now):
        """An app whose HK is more than twice its last interval late (rate 0, app stopped)."""
        for mid, last in self.last.items():
            gap = self.interval[mid]
            if last is not None and gap and now - last > 2 * max(gap, 1.0):
                self.cells[mid]["interval"].setText(f"no HK for {now - last:.0f} s (was {gap:.1f} s)")

    def closeEvent(self, event):  # noqa: N802 - Qt name
        if self.thread is not None:
            self.thread.runs = False
            self.thread.wait(2000)
        super().closeEvent(event)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Schedule App telemetry")
    args, _ = parser.parse_known_args(argv)  # the Telemetry System passes --title, --appid, --sub, ...
    return args


if __name__ == "__main__":
    parse_args()
    app = QApplication(sys.argv)
    page = ScheduleTelemetry()
    page.show()
    page.raise_()
    sys.exit(app.exec_())
