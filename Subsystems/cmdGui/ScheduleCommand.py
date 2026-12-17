#!/usr/bin/env python3
"""MESL APP SET_RATE: SCH_LAB SET_RATE (0x1886), the HK rate of one app.

    App         CI_LAB / TO_LAB / MESL APP / Other (fills the two MIDs below)
    HK request  the schedule table entry (hex)
    HK TLM      the telemetry TO_LAB downlinks (hex)
    Rate        seconds between HK requests, 0 = stop
    SET_RATE    send it        DEFAULT  the app's rate after a cFS restart

SCH_LAB answers only on the satellite console; the HK Rate telemetry page shows the
app's HK arriving at the new rate. Opened from the MESL APP command page (SET_RATE row): the
report puts HK rate changes "through MESL_APP", but the command itself goes straight to
SCH_LAB on MID 0x1886.

    python3 ScheduleCommand.py --address=127.0.0.1 --port=1234
"""

import argparse
import sys
from pathlib import Path

from PyQt5.QtWidgets import (QApplication, QComboBox, QDialog, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
                             QPushButton, QSpinBox, QVBoxLayout)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import file_relay  # noqa: E402
import gs_instance  # noqa: E402
import sch_lab  # noqa: E402

OTHER = "Other"


class ScheduleCommand(QDialog):

    def __init__(self, host, port, sender=None, parent=None):
        super().__init__(parent)
        self.host, self.port = host, port
        self.sender = sender or file_relay.TcSender(host, port, source="ScheduleApp")
        self.setWindowTitle(gs_instance.title("MESL APP SET_RATE (SCH_LAB)"))
        self.resize(460, 240)

        self.combo_app = QComboBox()
        for app in sch_lab.APPS:
            self.combo_app.addItem(app.name)
        self.combo_app.addItem(OTHER)
        self.combo_app.currentIndexChanged.connect(self.pick_app)
        self.edit_request = QLineEdit()
        self.edit_request.setToolTip("SCH_LAB schedule entry: the app's HK request MID")
        self.edit_tlm = QLineEdit()
        self.edit_tlm.setToolTip("The app's HK telemetry MID (0x0800-0x0FFF), downlinked by TO_LAB")
        self.spin_rate = QSpinBox()
        self.spin_rate.setRange(0, sch_lab.MAX_RATE)
        self.spin_rate.setSuffix(" s")
        self.spin_rate.setToolTip("Seconds between HK requests; 0 stops them")

        self.btn_set_rate = QPushButton("SET_RATE")
        self.btn_set_rate.setToolTip("SCH_LAB SET_RATE (0x1886): the new HK rate of this entry")
        self.btn_set_rate.clicked.connect(lambda: self.set_rate())  # not clicked(checked): rate would be False = 0
        self.btn_default = QPushButton("DEFAULT")
        self.btn_default.setToolTip("SET_RATE with the app's default rate (the rate after a cFS restart)")
        self.btn_default.clicked.connect(lambda: self.set_default())

        grid = QGridLayout()
        grid.addWidget(QLabel("App"), 0, 0)
        grid.addWidget(self.combo_app, 0, 1)
        grid.addWidget(QLabel("HK request MID"), 1, 0)
        grid.addWidget(self.edit_request, 1, 1)
        grid.addWidget(QLabel("HK TLM MID"), 2, 0)
        grid.addWidget(self.edit_tlm, 2, 1)
        grid.addWidget(QLabel("Rate"), 3, 0)
        grid.addWidget(self.spin_rate, 3, 1)
        buttons = QHBoxLayout()
        buttons.addWidget(self.btn_set_rate)
        buttons.addWidget(self.btn_default)

        self.lbl_status = QLabel("")
        self.lbl_status.setWordWrap(True)
        self.btn_close = QPushButton("Close")
        self.btn_close.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addWidget(QLabel(f"Target: {host}:{port}"))
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)

        layout = QVBoxLayout(self)
        layout.addLayout(grid)
        layout.addLayout(buttons)
        layout.addWidget(self.lbl_status)
        layout.addStretch(1)
        layout.addLayout(bottom)
        for button in (self.btn_set_rate, self.btn_default, self.btn_close):
            button.setAutoDefault(False)
        self.pick_app(0)

    def _app(self):
        i = self.combo_app.currentIndex()
        return sch_lab.APPS[i] if 0 <= i < len(sch_lab.APPS) else None

    def pick_app(self, index):
        app = sch_lab.APPS[index] if 0 <= index < len(sch_lab.APPS) else None
        editable = app is None
        self.edit_request.setReadOnly(not editable)
        self.edit_tlm.setReadOnly(not editable)
        self.btn_default.setEnabled(not editable)
        if app is not None:
            self.edit_request.setText(f"0x{app.request_mid:04X}")
            self.edit_tlm.setText(f"0x{app.tlm_mid:04X}")
            self.spin_rate.setValue(app.default_rate)

    def _status(self, text, ok=True):
        print(text)
        self.lbl_status.setText(text)
        self.lbl_status.setStyleSheet("color: green;" if ok else "color: red;")

    def set_rate(self, rate=None):
        rate = self.spin_rate.value() if rate is None else rate
        try:
            request = int(self.edit_request.text().strip(), 16)
            tlm = int(self.edit_tlm.text().strip() or "0", 16)
            packet = sch_lab.set_rate_command(request, tlm, rate)
        except ValueError as exc:
            self._status(f"SET_RATE not sent: {exc}", ok=False)
            return False
        error = self.sender.send(packet)
        what = f"SET_RATE {request:#06x} -> {'stop' if rate == 0 else f'every {rate} s'}"
        if error:
            self._status(f"{what} not sent: {error}", ok=False)
            return False
        try:
            sch_lab.record_rate(request, rate)  # the HK Rate page shows it as Set Rate
        except OSError as exc:
            print(f"SET_RATE: cannot record the rate: {exc}")
        self._status(f"{what} sent to {self.host}:{self.port} (watch HK {tlm:#06x} on the HK Rate page)")
        return True

    def set_default(self):
        app = self._app()
        if app is None:
            return False
        self.spin_rate.setValue(app.default_rate)
        return self.set_rate(app.default_rate)

    def closeEvent(self, event):  # noqa: N802 - Qt name
        self.sender.close()
        super().closeEvent(event)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="MESL APP SET_RATE (SCH_LAB)")
    parser.add_argument("--address", "--host", dest="host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1234)
    args, _ = parser.parse_known_args(argv)  # the Command System also passes --title, --pktid, ...
    return args


if __name__ == "__main__":
    args = parse_args()
    app = QApplication(sys.argv)
    page = ScheduleCommand(args.host.strip('"'), args.port)
    page.show()
    page.raise_()
    sys.exit(app.exec_())
