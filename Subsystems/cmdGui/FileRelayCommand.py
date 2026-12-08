#!/usr/bin/env python3
"""Data commands: one window, uplink on top, downlink below.

    Uplink    [file] Browse...  DestTag  START     send a file to the relay engine
    Downlink  [file on board]  DL_START            ask the satellite to send a file down

START runs the whole upload by itself (lib_sdls/file_relay.AutoUpload): relay START, every
DATA chunk, END, then whatever the relay status (0x08C2) asks for, until the satellite has
the file complete. While it runs the button reads STOP; STOP cancels the upload on board.
The window gets the relay status from RoutingService over zmq, like the telemetry pages,
so the Ground System must be running and telemetry must be sent to this station.

Opened from the Command System main page ("Data"). Every command goes through the same
SDLP path as the other pages (sdlp_link.encapsulate_tc -> UDP --host:--port).

    python3 FileRelayCommand.py --host=127.0.0.1 --port=1234
"""

import argparse
import sys
from pathlib import Path

from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import (QApplication, QDialog, QFileDialog, QGridLayout, QGroupBox, QHBoxLayout, QLabel,
                             QLineEdit, QPushButton, QSpinBox, QVBoxLayout)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import file_relay  # noqa: E402
import gs_instance  # noqa: E402
import file_rx  # noqa: E402


class StatusListener(QThread):
    """zmq subscriber: puts every relay status (0x08C2) into the StatusBox."""

    def __init__(self, box):
        super().__init__()
        import zmq  # noqa: PLC0415

        self.box = box
        self.runs = True
        self.context = zmq.Context()
        self.subscriber = self.context.socket(zmq.SUB)
        self.subscriber.connect(gs_instance.ipc_address())
        self.subscriber.setsockopt_string(zmq.SUBSCRIBE, "GroundSystem")

    def run(self):
        while self.runs:
            if self.subscriber.poll(200):
                _, datagram = self.subscriber.recv_multipart()
                if file_rx.packet_mid(datagram) == file_rx.FILE_RELAY_STATUS_TLM_MID:
                    status = file_rx.parse_status(datagram)
                    if status is not None:
                        self.box.put(status)


class UploadWorker(QThread):
    """Runs AutoUpload off the GUI thread."""

    step = pyqtSignal(str)
    done = pyqtSignal(bool, str)

    def __init__(self, sender, upload, dest_tag, box):
        super().__init__()
        self.job = file_relay.AutoUpload(sender.send, upload, dest_tag, box, report=self.step.emit)

    def stop(self):
        self.job.stop()

    def run(self):
        ok, message = self.job.run()
        self.done.emit(ok, message)


class FileRelayCommand(QDialog):

    def __init__(self, host, port, sender=None, status_box=None, parent=None):
        super().__init__(parent)
        self.host, self.port = host, port
        self.sender = sender or file_relay.TcSender(host, port)
        self.upload = None
        self.worker = None
        self.listener = None
        if status_box is None:
            status_box = file_relay.StatusBox()
            self.listener = StatusListener(status_box)
            self.listener.start()
        self.box = status_box
        self.setWindowTitle(gs_instance.title("Data"))
        self.resize(600, 300)

        # --- uplink ---
        self.edit_file = QLineEdit()
        self.edit_file.setPlaceholderText("file to send (name at most 14 bytes, at most 4 MiB)")
        self.btn_browse = QPushButton("Browse...")
        self.btn_browse.clicked.connect(self.browse)
        self.spin_tag = QSpinBox()
        self.spin_tag.setRange(0, 255)
        self.spin_tag.setValue(2)
        self.spin_tag.setToolTip("DestTag: the station that gets the file")
        self.lbl_file = QLabel("")
        self.btn_start = QPushButton("START")
        self.btn_start.setToolTip("Send the file: START, DATA and END, resending what the satellite misses, "
                                  "until it has the whole file")
        self.btn_start.clicked.connect(self.start)

        up = QGridLayout()
        up.addWidget(QLabel("File"), 0, 0)
        up.addWidget(self.edit_file, 0, 1)
        up.addWidget(self.btn_browse, 0, 2)
        up.addWidget(QLabel("DestTag"), 1, 0)
        up.addWidget(self.spin_tag, 1, 1)
        up.addWidget(self.btn_start, 1, 2)
        up.addWidget(self.lbl_file, 2, 0, 1, 3)
        up_box = QGroupBox("Uplink: send a file")
        up_box.setLayout(up)

        # --- downlink ---
        self.edit_dl_file = QLineEdit()
        self.edit_dl_file.setPlaceholderText("file on board, full path (e.g. /cf/relay/x.bin)")
        self.btn_dl_start = QPushButton("DL_START")
        self.btn_dl_start.setToolTip("FILE_DL START: the satellite sends this file down (0x08C0, DestTag 0)")
        self.btn_dl_start.clicked.connect(self.dl_start)
        dl_row = QHBoxLayout()
        dl_row.addWidget(QLabel("Filename"))
        dl_row.addWidget(self.edit_dl_file, 1)
        dl_row.addWidget(self.btn_dl_start)
        down_box = QGroupBox("Downlink: get a file on board")
        down_box.setLayout(dl_row)

        # --- status line, close ---
        self.lbl_status = QLabel("")
        self.lbl_status.setWordWrap(True)
        self.btn_close = QPushButton("Close")
        self.btn_close.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addWidget(QLabel(f"Target: {host}:{port}"))
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)

        layout = QVBoxLayout(self)
        layout.addWidget(up_box)
        layout.addWidget(down_box)
        layout.addWidget(self.lbl_status)
        layout.addStretch(1)
        layout.addLayout(bottom)

        # Enter in a field must not press a button.
        for button in (self.btn_browse, self.btn_start, self.btn_dl_start, self.btn_close):
            button.setAutoDefault(False)

    # --- helpers ---

    def _status(self, text, ok=True):
        print(text)
        self.lbl_status.setText(text)
        self.lbl_status.setStyleSheet("color: green;" if ok else "color: red;")

    def _load_upload(self):
        try:
            self.upload = file_relay.UploadFile(self.edit_file.text().strip())
        except ValueError as exc:
            self.upload = None
            self.lbl_file.setText("")
            self._status(str(exc), ok=False)
            return None
        u = self.upload
        self.lbl_file.setText(f"{u.board_name}: {u.size} B, {len(file_relay.plan_chunks(u.size))} chunks")
        return u

    def busy(self):
        return self.worker is not None and self.worker.isRunning()

    # --- uplink ---

    def browse(self):
        path, _ = QFileDialog.getOpenFileName(self, "File to send")
        if path:
            self.edit_file.setText(path)
            self._load_upload()

    def start(self):
        """START, or STOP while an upload runs."""
        if self.busy():
            self.worker.stop()
            self._status("stopping...")
            return False
        u = self._load_upload()
        if u is None:
            return False
        self._status(f"sending {u.board_name} ({u.size} B, tag {self.spin_tag.value()})")
        self.btn_start.setText("STOP")
        self.btn_browse.setEnabled(False)
        self.worker = UploadWorker(self.sender, u, self.spin_tag.value(), self.box)
        self.worker.step.connect(self.lbl_status.setText)
        self.worker.done.connect(self._upload_done)
        self.worker.start()
        return True

    def _upload_done(self, ok, message):
        self.btn_start.setText("START")
        self.btn_browse.setEnabled(True)
        self._status(message, ok=ok)

    # --- downlink ---

    def dl_start(self):
        path = self.edit_dl_file.text().strip()
        try:
            packet = file_rx.start_command(path)
        except ValueError as exc:
            self._status(str(exc), ok=False)
            return False
        error = self.sender.send(packet)
        if error:
            self._status(f"DL_START {path} not sent: {error}", ok=False)
            return False
        self._status(f"DL_START {path} sent to {self.host}:{self.port}")
        return True

    def closeEvent(self, event):  # noqa: N802 - Qt name
        if self.worker is not None:
            self.worker.stop()
            self.worker.wait(5000)
        if self.listener is not None:
            self.listener.runs = False
            self.listener.wait(2000)
        self.sender.close()
        super().closeEvent(event)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Data commands")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=1234)
    args, _ = parser.parse_known_args(argv)
    return args


if __name__ == "__main__":
    args = parse_args()
    app = QApplication(sys.argv)
    page = FileRelayCommand(args.host, args.port)
    page.show()
    page.raise_()
    sys.exit(app.exec_())
