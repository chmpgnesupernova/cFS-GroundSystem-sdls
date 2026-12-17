#!/usr/bin/env python3
"""HK Rate: every app's HK and the rate SCH_LAB asks for it, in one table.

    APP            ES, EVS, SB, TBL, TIME, SAMPLE_APP, SCH_LAB, BLINKY, DATA, then the ones SET_RATE
                   can change: CI_LAB, TO_LAB, MESL APP (lib_sdls/sch_lab.HK_APPS)
    HK MID         the app's HK telemetry MID ("none": the app has no HK)
    Default Rate   seconds between HK requests in SCH_LAB's schedule table (sch_lab_table.c)
    Set Rate       the rate last sent with SET_RATE from this ground station (MESL APP command
                   page, SET_RATE), else the default; 0 = stopped
    Packets        HK packets since the window opened
    Last           ground time of the last one

Only CI_LAB, TO_LAB and MESL APP are in SCH_LAB's schedule table, so only their rate can be
changed. The other apps' entries are commented out on board (SCH_LAB never asks for their HK and
refuses SET_RATE for them), or the app has no HK: their rates show as 0.

Opened from the Telemetry System main page ("HK Rate").
"""

import argparse
import sys
import time
from pathlib import Path

import zmq
from PyQt5.QtCore import QThread, QTimer, pyqtSignal
from PyQt5.QtWidgets import (QApplication, QDialog, QHBoxLayout, QHeaderView, QLabel, QPushButton, QTableWidget,
                             QTableWidgetItem, QVBoxLayout)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import file_rx  # noqa: E402
import gs_instance  # noqa: E402
import sch_lab  # noqa: E402

COLUMNS = ("APP", "HK MID", "Default Rate", "Set Rate", "Packets", "Last")
COL_APP, COL_MID, COL_DEFAULT, COL_SET, COL_PACKETS, COL_LAST = range(len(COLUMNS))


def topic(mid):
    """zmq topic RoutingService publishes this MID on (as GenericTelemetry subscribes)."""
    return f"GroundSystem.Spacecraft1.TelemetryPackets.{hex(mid)}"


def rate_text(rate):
    return "0 (stopped)" if rate == 0 else f"{rate} s"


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

    def __init__(self, listen=True, clock=time.time, rates=sch_lab.read_rates, parent=None):
        super().__init__(parent)
        self.clock, self.read_rates = clock, rates
        self.apps = list(sch_lab.HK_APPS)
        self.by_mid = {a.tlm_mid: a for a in self.apps if a.tlm_mid is not None}
        self.count = {a.name: 0 for a in self.apps}
        self.setWindowTitle(gs_instance.title("HK Rate"))
        self.resize(680, 560)

        self.table = QTableWidget(len(self.apps), len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        for row, app in enumerate(self.apps):
            texts = (app.name, "none" if app.tlm_mid is None else f"0x{app.tlm_mid:04X}",
                     rate_text(app.default_rate), "", "0", "-")
            for col, text in enumerate(texts):
                item = QTableWidgetItem(text)
                if not app.settable:
                    item.setToolTip("Not in SCH_LAB's schedule table: its HK is not asked for and SET_RATE "
                                    "is refused" if app.tlm_mid is not None else "This app has no HK")
                self.table.setItem(row, col, item)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setStretchLastSection(True)

        note = QLabel("Only CI_LAB, TO_LAB and MESL APP are in SCH_LAB's schedule table; the other rates are 0 "
                      "(not asked for on board). Set Rate: last SET_RATE from this station.")
        note.setWordWrap(True)
        self.btn_close = QPushButton("Close")
        self.btn_close.setAutoDefault(False)
        self.btn_close.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)

        layout = QVBoxLayout(self)
        layout.addWidget(self.table, 1)
        layout.addWidget(note)
        layout.addLayout(bottom)
        self.refresh_rates()

        self.timer = QTimer(self)  # Set Rate follows the SET_RATE window
        self.timer.timeout.connect(self.refresh_rates)
        self.timer.start(1000)
        self.thread = None
        if listen:
            self.thread = HkReceiver(list(self.by_mid))
            self.thread.packet.connect(self.handle_packet)
            self.thread.start()

    def cell(self, name, col):
        row = [a.name for a in self.apps].index(name)
        return self.table.item(row, col).text()

    def refresh_rates(self):
        rates = self.read_rates()
        for row, app in enumerate(self.apps):
            rate = rates.get(app.request_mid, app.default_rate) if app.settable else 0
            self.table.item(row, COL_SET).setText(rate_text(rate))

    def handle_packet(self, packet):
        app = self.by_mid.get(file_rx.packet_mid(packet))
        if app is None:
            return None
        row = self.apps.index(app)
        self.count[app.name] += 1
        self.table.item(row, COL_PACKETS).setText(str(self.count[app.name]))
        self.table.item(row, COL_LAST).setText(time.strftime("%H:%M:%S", time.localtime(self.clock())))
        return app

    def closeEvent(self, event):  # noqa: N802 - Qt name
        self.timer.stop()
        if self.thread is not None:
            self.thread.runs = False
            self.thread.wait(2000)
        super().closeEvent(event)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="HK Rate")
    args, _ = parser.parse_known_args(argv)  # the Telemetry System passes --title, --appid, --sub, ...
    return args


if __name__ == "__main__":
    parse_args()
    app = QApplication(sys.argv)
    page = ScheduleTelemetry()
    page.show()
    page.raise_()
    sys.exit(app.exec_())
