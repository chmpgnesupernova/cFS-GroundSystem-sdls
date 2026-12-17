#!/usr/bin/env python3
"""STATUS: which cFS apps run, from the APP_STATUS answers (0x08D3), one row per app.

The window looks like the Telemetry System main page (UiTelemetrysystemdialog):

    App            ES, EVS, SB, TBL, TIME (cFE core), then the apps of the startup script:
                   SAMPLE_APP, CI_LAB_APP, TO_LAB_APP, SCH_LAB_APP, BLINKY_APP, DATA, MESL_APP
    Running        YES / NO from the latest APP_STATUS of the app, "-" before the first one;
                   always YES for the cFE core services (they are not in the startup script and
                   the ground does not touch them)
    Startup        ENABLED / DISABLED / NOT IN SCRIPT from the latest APP_STATUS (follows
                   SET_STARTUP), "cFE core" for the core services
    Packet Count   APP_STATUS packets received for the app since the window opened
    Display Page   the app's page (also a click on the row)

A packet is put under the AppName it carries; a name that is not listed (e.g. one typed by
mistake) gets its own row at the bottom. The app page looks like a Generic Telemetry page
(UiGenerictelemetrydialog): Telemetry Point Label / Value of the latest APP_STATUS, Packet ID
0x08D3 and its Sequence Count, updated as packets come.

APP_STATUS only comes as the answer to MESL APP GET_APP_STATUS (Command System, MESL APP page),
asked with the cFE name (CFE_ES, MSN_APP, FILE_DL, ...). Opened from the Telemetry System main
page ("STATUS").
"""

import argparse
import sys
import time
from pathlib import Path

import zmq
from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import QApplication, QDialog, QHeaderView, QPushButton, QTableWidgetItem

sys.path.insert(0, str(Path(__file__).resolve().parent))  # the Ui* layouts next to this file
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
from UiGenerictelemetrydialog import UiGenerictelemetrydialog  # noqa: E402
from UiTelemetrysystemdialog import UiTelemetrysystemdialog  # noqa: E402

import app_status  # noqa: E402
import gs_instance  # noqa: E402

COL_APP, COL_RUNNING, COL_STARTUP, COL_COUNT, COL_PAGE = range(5)
CORE_NOTE = "running normally (cFE core service: always runs, not in the startup script)"

# Telemetry Point Label -> value of the latest APP_STATUS (as msn-app-status-tlm.txt names them)
POINTS = (
    ("State", None),
    ("App Name", lambda s: s["AppName"]),
    ("Running", lambda s: s["Running"]),
    ("Startup", lambda s: s["Startup"]),
    ("Priority", lambda s: s["Priority"]),
    ("Stack Size", lambda s: s["StackSize"]),
    ("Execution Counter", lambda s: s["ExecutionCounter"]),
    ("Child Tasks", lambda s: s["ChildTasks"]),
    ("Packets Received", None),
    ("Last Received", lambda s: time.strftime("%H:%M:%S", time.localtime(s["time"]))),
)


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


class StatusDetail(QDialog, UiGenerictelemetrydialog):
    """One app, in the Generic Telemetry page layout: the latest APP_STATUS point by point."""

    def __init__(self, app_name, log, parent=None):
        super().__init__(parent)
        self.setupUi(self)
        self.app_name, self.log = app_name, log
        title = f"STATUS {app_status.display_name(app_name)}"
        self.setWindowTitle(gs_instance.title(title))
        self.sub_system_line_edit.setText(app_status.display_name(app_name))
        self.packet_id.display(hex(app_status.APP_STATUS_TLM_MID))
        tbl = self.tbl_telemetry
        for row, (label, _) in enumerate(POINTS):
            tbl.insertRow(row)
            tbl.setItem(row, 0, QTableWidgetItem(label))
            tbl.setItem(row, 1, QTableWidgetItem("-"))
        tbl.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        tbl.verticalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.refresh()

    def value(self, label):
        row = [p[0] for p in POINTS].index(label)
        return self.tbl_telemetry.item(row, 1).text()

    def values(self):
        """Telemetry Point Label -> text. A core service shows as running normally even before
        (or without) an APP_STATUS of its own."""
        latest = self.log.latest(self.app_name)
        core = app_status.is_core(self.app_name)
        out = {label: (str(get(latest)) if latest is not None and get is not None else "-")
               for label, get in POINTS}
        out["Packets Received"] = str(self.log.count(self.app_name))
        if core:
            out["App Name"] = self.app_name
            out["Running"] = "YES"
            out["Startup"] = app_status.CORE_STARTUP
            out["State"] = CORE_NOTE
        elif latest is None:
            out["State"] = "no APP_STATUS yet (MESL APP GET_APP_STATUS " + self.app_name + ")"
        else:
            out["State"] = "running" if latest["Running"] == "YES" else "not running"
        return out

    def refresh(self):
        latest = self.log.latest(self.app_name)
        values = self.values()
        for row, (label, _) in enumerate(POINTS):
            self.tbl_telemetry.item(row, 1).setText(values[label])
        if latest is not None:
            self.sequence_count.setValue(latest["seq"])


class StatusTelemetry(QDialog, UiTelemetrysystemdialog):

    def __init__(self, listen=True, parent=None):
        super().__init__(parent)
        self.setupUi(self)
        self.log = app_status.StatusLog()
        self.details = {}
        self.rows = []  # cFE name of each table row
        self.setWindowTitle(gs_instance.title("STATUS"))
        self.resize(640, 600)
        self.label.setText("cFS App Status (APP_STATUS 0x08D3)")
        self.label_6.setText("STATUS Packets Received")
        self.label_2.setText("Apps (GET_APP_STATUS: Command System, MESL APP)")
        tbl = self.tbl_tlm_sys
        tbl.setColumnCount(5)
        for col, text in ((COL_APP, "App"), (COL_RUNNING, "Running"), (COL_STARTUP, "Startup"),
                          (COL_COUNT, "Packet Count"), (COL_PAGE, " ")):
            tbl.setHorizontalHeaderItem(col, QTableWidgetItem(text))
        for name in app_status.APPS:
            self._add_row(name)
        tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        tbl.horizontalHeader().setStretchLastSection(True)
        tbl.cellClicked.connect(lambda row, _col: self.open_detail(self.rows[row]))

        self.thread = None
        if listen:
            self.thread = StatusReceiver()
            self.thread.packet.connect(self.handle_packet)
            self.thread.start()

    def _add_row(self, name):
        tbl = self.tbl_tlm_sys
        row = tbl.rowCount()
        tbl.insertRow(row)
        core = app_status.is_core(name)
        for col, text in ((COL_APP, app_status.display_name(name)), (COL_RUNNING, "YES" if core else "-"),
                          (COL_STARTUP, app_status.CORE_STARTUP if core else "-"), (COL_COUNT, "0")):
            item = QTableWidgetItem(text)
            item.setToolTip(f"cFE name {name}")
            tbl.setItem(row, col, item)
        button = QPushButton("Display Page")
        button.setAutoDefault(False)
        button.clicked.connect(lambda _=False, n=name: self.open_detail(n))
        tbl.setCellWidget(row, COL_PAGE, button)
        self.rows.append(name)

    def cell(self, name, col):
        return self.tbl_tlm_sys.item(self.rows.index(name), col).text()

    def handle_packet(self, packet):
        status = app_status.parse(packet)
        if status is None:
            return None
        name = self.log.add(status)
        if name not in self.rows:
            self._add_row(name)
        row = self.rows.index(name)
        core = app_status.is_core(name)
        self.tbl_tlm_sys.item(row, COL_RUNNING).setText("YES" if core else status["Running"])
        self.tbl_tlm_sys.item(row, COL_STARTUP).setText(app_status.CORE_STARTUP if core else status["Startup"])
        self.tbl_tlm_sys.item(row, COL_COUNT).setText(str(self.log.count(name)))
        self.packet_count.setValue(self.log.total())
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
