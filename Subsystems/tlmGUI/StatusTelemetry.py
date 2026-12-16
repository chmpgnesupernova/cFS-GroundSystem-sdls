#!/usr/bin/env python3
"""STATUS: the APP_STATUS answers (0x08D3) of every cFS app, counted per app.

    App button   cFE name (MSN_APP shown as MESL_APP); opens that app's detail window
    Packets      APP_STATUS packets received for the app since the window opened
    Last         ground time of the latest one
    Running      NO / YES, Startup  NOT IN SCRIPT / ENABLED / DISABLED (latest packet)

A packet is put under the AppName it carries, so one window follows every app. An
AppName that is not in the list (e.g. a name typed by mistake) gets its own row at the
bottom. The detail window shows the latest packet field by field, its bytes, and every
packet received for the app, newest first.

APP_STATUS only comes as the answer to MESL APP GET_APP_STATUS (Command System, MESL APP
page). Opened from the Telemetry System main page ("STATUS").
"""

import argparse
import sys
import time
from pathlib import Path

import zmq
from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import (QApplication, QDialog, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel,
                             QPlainTextEdit, QPushButton, QTableWidget, QTableWidgetItem, QVBoxLayout)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import app_status  # noqa: E402
import gs_instance  # noqa: E402

HISTORY_COLUMNS = ("Time", "Seq") + app_status.FIELDS


def stamp(t):
    return time.strftime("%H:%M:%S", time.localtime(t))


class StatusReceiver(QThread):
    """zmq subscriber: emits every APP_STATUS packet."""

    packet = pyqtSignal(bytes)

    def __init__(self):
        super().__init__()
        self.runs = True
        self.context = zmq.Context()
        self.subscriber = self.context.socket(zmq.SUB)
        self.subscriber.connect(gs_instance.ipc_address())
        self.subscriber.setsockopt_string(zmq.SUBSCRIBE, "GroundSystem")

    def run(self):
        while self.runs:
            if self.subscriber.poll(200):
                _, datagram = self.subscriber.recv_multipart()
                if datagram[:2] == app_status.APP_STATUS_TLM_MID.to_bytes(2, "big"):
                    self.packet.emit(datagram)


class StatusDetail(QDialog):
    """One app: the latest APP_STATUS field by field, and every one received."""

    def __init__(self, app_name, log, parent=None):
        super().__init__(parent)
        self.app_name, self.log = app_name, log
        self.setWindowTitle(gs_instance.title(f"STATUS: {app_status.display_name(app_name)}"))
        self.resize(760, 460)

        self.lbl_count = QLabel()
        self.values = {}
        grid = QGridLayout()
        grid.addWidget(QLabel("App"), 0, 0)
        grid.addWidget(QLabel(f"{app_status.display_name(app_name)}  (AppName {app_name})"), 0, 1)
        grid.addWidget(QLabel("Packets"), 1, 0)
        grid.addWidget(self.lbl_count, 1, 1)
        for row, name in enumerate(("Received",) + app_status.FIELDS, start=2):
            self.values[name] = QLabel("-")
            grid.addWidget(QLabel(name), row, 0)
            grid.addWidget(self.values[name], row, 1)
        latest_box = QGroupBox("Latest APP_STATUS (0x08D3)")
        latest_box.setLayout(grid)

        self.raw = QPlainTextEdit()
        self.raw.setReadOnly(True)
        self.raw.setMaximumHeight(60)
        raw_box = QGroupBox("Latest packet bytes")
        QVBoxLayout(raw_box).addWidget(self.raw)

        self.history = QTableWidget(0, len(HISTORY_COLUMNS))
        self.history.setHorizontalHeaderLabels(HISTORY_COLUMNS)
        self.history.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        self.history.setEditTriggers(QTableWidget.NoEditTriggers)
        history_box = QGroupBox("Every APP_STATUS received, newest first")
        QVBoxLayout(history_box).addWidget(self.history)

        self.btn_close = QPushButton("Close")
        self.btn_close.setAutoDefault(False)
        self.btn_close.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)

        layout = QVBoxLayout(self)
        layout.addWidget(latest_box)
        layout.addWidget(raw_box)
        layout.addWidget(history_box, 1)
        layout.addLayout(bottom)
        self.refresh()

    def refresh(self):
        records = self.log.records.get(self.app_name, [])
        self.lbl_count.setText(str(len(records)))
        latest = records[-1] if records else None
        if latest is not None:
            self.values["Received"].setText(stamp(latest["time"]))
            for name in app_status.FIELDS:
                self.values[name].setText(str(latest[name]))
            self.raw.setPlainText(latest["raw"].hex(" "))
        self.history.setRowCount(len(records))
        for row, record in enumerate(reversed(records)):
            cells = (stamp(record["time"]), record["seq"]) + tuple(record[n] for n in app_status.FIELDS)
            for col, value in enumerate(cells):
                self.history.setItem(row, col, QTableWidgetItem(str(value)))


class StatusTelemetry(QDialog):

    def __init__(self, listen=True, parent=None):
        super().__init__(parent)
        self.log = app_status.StatusLog()
        self.details = {}
        self.setWindowTitle(gs_instance.title("STATUS"))
        self.resize(620, 360)

        self.grid = QGridLayout()
        for col, head in enumerate(("App", "Packets", "Last", "Running", "Startup")):
            self.grid.addWidget(QLabel(f"<b>{head}</b>"), 0, col)
        self.buttons, self.cells = {}, {}
        for name in app_status.APPS:
            self._add_row(name)
        apps_box = QGroupBox(f"APP_STATUS ({hex(app_status.APP_STATUS_TLM_MID)}) per app: click an app for details")
        apps_box.setLayout(self.grid)

        self.lbl_total = QLabel()
        hint = QLabel("APP_STATUS is the answer to GET_APP_STATUS (Command System, MESL APP page).")
        hint.setWordWrap(True)
        self.btn_close = QPushButton("Close")
        self.btn_close.setAutoDefault(False)
        self.btn_close.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addWidget(self.lbl_total)
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)

        layout = QVBoxLayout(self)
        layout.addWidget(apps_box)
        layout.addWidget(hint)
        layout.addStretch(1)
        layout.addLayout(bottom)
        self._show_total()

        self.thread = None
        if listen:
            self.thread = StatusReceiver()
            self.thread.packet.connect(self.handle_packet)
            self.thread.start()

    def _add_row(self, name):
        row = len(self.buttons) + 1
        button = QPushButton(app_status.display_name(name))
        button.setAutoDefault(False)
        button.setToolTip(f"APP_STATUS received for {name}")
        button.clicked.connect(lambda _=False, n=name: self.open_detail(n))
        cells = {key: QLabel(text) for key, text in
                 (("count", "0"), ("last", "-"), ("running", "-"), ("startup", "-"))}
        for col, widget in enumerate((button, cells["count"], cells["last"], cells["running"], cells["startup"])):
            self.grid.addWidget(widget, row, col)
        self.buttons[name], self.cells[name] = button, cells

    def _show_total(self):
        self.lbl_total.setText(f"APP_STATUS packets: {self.log.total()}")

    def handle_packet(self, packet):
        status = app_status.parse(packet)
        if status is None:
            return None
        name = self.log.add(status)
        if name not in self.cells:
            self._add_row(name)
        cells = self.cells[name]
        cells["count"].setText(str(self.log.count(name)))
        cells["last"].setText(stamp(status["time"]))
        cells["running"].setText(status["Running"])
        cells["startup"].setText(status["Startup"])
        self._show_total()
        if name in self.details:
            self.details[name].refresh()
        return name

    def open_detail(self, name):
        detail = self.details.get(name)
        if detail is None:
            detail = StatusDetail(name, self.log, self)
            self.details[name] = detail
        detail.refresh()
        detail.show()
        detail.raise_()
        return detail

    def closeEvent(self, event):  # noqa: N802 - Qt name
        if self.thread is not None:
            self.thread.runs = False
            self.thread.wait(2000)
        super().closeEvent(event)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="STATUS")
    args, _ = parser.parse_known_args(argv)  # the Telemetry System passes --title, --appid, --sub, ...
    return args


if __name__ == "__main__":
    parse_args()
    app = QApplication(sys.argv)
    page = StatusTelemetry()
    page.show()
    page.raise_()
    sys.exit(app.exec_())
