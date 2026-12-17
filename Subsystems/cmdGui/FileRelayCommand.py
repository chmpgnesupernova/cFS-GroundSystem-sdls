#!/usr/bin/env python3
"""DATA commands: a chooser, then one window for UPLINK, DOWNLINK or RELAY, each with START only.

    UPLINK    send a ground file to /cf/inbox (FILE_DL upload engine, 0x18C2, status 0x08C1)
              My IP, File, Progress, START
    DOWNLINK  get a file on board (FILE_DL, 0x18C0, segments 0x08C0)
              Filename, START; Received, Missing, CRC-32
    RELAY     send a ground file to /cf/relay; the satellite sends it on to DestTag
              (relay engine, 0x18C3, status 0x08C2)
              My IP, File, DestTag, Progress, START

START runs the whole transfer by itself:
    UPLINK / RELAY  OUTPUT_ENABLE (TM to My IP), START, every DATA chunk, END, then DATA for
                    what the status lists missing and END again, until the status shows
                    COMPLETE (file_relay.AutoUpload; the status comes from RoutingService over
                    zmq). START (shown as STOP) while it runs stops it and CANCELs on board.
    DOWNLINK        START, then follows the file in the DATA telemetry window: RESEND for the
                    missing ranges when it goes quiet, DONE with the CRC when it is complete
                    (file_relay.AutoDownlink, through the state file that window writes).

Opened from the Command System main page (the "DATA" row). Every command goes through the
same SDLP path as the other pages (sdlp_link.encapsulate_tc -> UDP --host:--port).

    python3 FileRelayCommand.py --address=127.0.0.1 --port=1234 [--mode=uplink|downlink|relay]
"""

import argparse
import sys
from pathlib import Path

from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import (QApplication, QDialog, QFileDialog, QGridLayout, QGroupBox, QHBoxLayout, QLabel,
                             QLineEdit, QProgressBar, QPushButton, QSpinBox, QVBoxLayout)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import file_relay  # noqa: E402
import gs_instance  # noqa: E402
import file_rx  # noqa: E402

MODES = ("UPLINK", "DOWNLINK", "RELAY")


class StatusListener(QThread):
    """zmq subscriber: puts every status of one engine (0x08C1 or 0x08C2) into the StatusBox."""

    def __init__(self, box, status_mid):
        super().__init__()
        import zmq  # noqa: PLC0415

        self.box, self.status_mid = box, status_mid
        self.runs = True
        self.context = zmq.Context()
        self.subscriber = self.context.socket(zmq.SUB)
        self.subscriber.connect(gs_instance.ipc_address())
        self.subscriber.setsockopt_string(zmq.SUBSCRIBE, "GroundSystem")

    def run(self):
        while self.runs:
            if self.subscriber.poll(200):
                _, datagram = self.subscriber.recv_multipart()
                if file_rx.packet_mid(datagram) == self.status_mid:
                    status = file_rx.parse_status(datagram)
                    if status is not None:
                        self.box.put(status)


class JobWorker(QThread):
    """Runs an AutoUpload / AutoDownlink off the GUI thread."""

    step = pyqtSignal(str)
    progress = pyqtSignal(int, int)
    finished_job = pyqtSignal(bool, str)

    def __init__(self, make_job):
        super().__init__()
        self.job = make_job(self)

    def stop(self):
        self.job.stop()

    def run(self):
        ok, message = self.job.run()
        self.finished_job.emit(ok, message)


class _DataWindow(QDialog):
    """What the three windows share: target, sender, status line, Close."""

    def __init__(self, title, host, port, sender=None, parent=None):
        super().__init__(parent)
        self.host, self.port = host, port
        self.sender = sender or file_relay.TcSender(host, port)
        self.worker = None
        self.closed = False  # closed windows are made anew (their socket is closed)
        self.setWindowTitle(gs_instance.title(f"DATA {title}"))
        self.lbl_status = QLabel("")
        self.lbl_status.setWordWrap(True)
        self.btn_close = QPushButton("Close")
        self.btn_close.clicked.connect(self.close)

    def _finish_layout(self, box):
        bottom = QHBoxLayout()
        bottom.addWidget(QLabel(f"Target: {self.host}:{self.port}"))
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)
        layout = QVBoxLayout(self)
        layout.addWidget(box)
        layout.addWidget(self.lbl_status)
        layout.addStretch(1)
        layout.addLayout(bottom)
        for button in self.findChildren(QPushButton):  # Enter in a field must not press a button
            button.setAutoDefault(False)

    def _status(self, text, ok=True):
        print(text)
        self.lbl_status.setText(text)
        self.lbl_status.setStyleSheet("color: green;" if ok else "color: red;")

    def _send(self, packet, what):
        error = self.sender.send(packet)
        if error:
            self._status(f"{what} not sent: {error}", ok=False)
            return False
        self._status(f"{what} sent to {self.host}:{self.port}")
        return True

    def busy(self):
        return self.worker is not None and self.worker.isRunning()

    def closeEvent(self, event):  # noqa: N802 - Qt name
        if self.worker is not None:
            self.worker.stop()
            self.worker.wait(3000)
        self.sender.close()
        self.closed = True
        super().closeEvent(event)


class UplinkWindow(_DataWindow):
    """UPLINK (engine file_relay.UPLOAD) and RELAY (file_relay.RELAY, with DestTag)."""

    def __init__(self, host, port, engine=file_relay.UPLOAD, sender=None, status_box=None, listen=True,
                 parent=None):
        super().__init__(engine.name, host, port, sender, parent)
        self.engine = engine
        self.upload = None
        self.box = status_box or file_relay.StatusBox()
        self.resize(640, 260)

        self.edit_my_ip = QLineEdit("127.0.0.1")
        self.edit_my_ip.setToolTip("This station's IP as the satellite sees it: START first points the TM there "
                                   "(OUTPUT_ENABLE), so the status comes back")
        self.edit_file = QLineEdit()
        where = "relay" if engine.relay else "upload"
        self.edit_file.setPlaceholderText(f"file to {where} (name at most {file_relay.MAX_NAME} bytes, "
                                          "at most 4 MiB)")
        self.btn_browse = QPushButton("Browse...")
        self.btn_browse.clicked.connect(self.browse)
        self.spin_tag = QSpinBox()
        self.spin_tag.setRange(0, 255)
        self.spin_tag.setValue(2)
        self.spin_tag.setToolTip("DestTag: the station that gets the file")
        self.bar = QProgressBar()
        self.bar.setValue(0)
        self.lbl_file = QLabel("")
        self.btn_start = QPushButton("START")
        self.btn_start.setToolTip("Send the whole file: START, DATA, END and the missing chunks again, "
                                  "until the satellite has checked it (press STOP to stop)")
        self.btn_start.clicked.connect(self.start)

        grid = QGridLayout()
        rows = [("My IP", self.edit_my_ip), ("File", self.edit_file)]
        if engine.relay:
            rows.append(("DestTag", self.spin_tag))
        rows.append(("Progress", self.bar))
        for row, (name, widget) in enumerate(rows):
            grid.addWidget(QLabel(name), row, 0)
            grid.addWidget(widget, row, 1)
        grid.addWidget(self.btn_browse, 1, 2)
        grid.addWidget(self.btn_start, len(rows) - 1, 2)
        grid.addWidget(self.lbl_file, len(rows), 0, 1, 3)
        title = ("Relay: send a file on to another station" if engine.relay
                 else f"Uplink: send a file to {engine.directory.rstrip('/')}")
        box = QGroupBox(title)
        box.setLayout(grid)
        self._finish_layout(box)

        self.listener = None
        if listen:
            self.listener = StatusListener(self.box, engine.status_mid)
            self.listener.start()

    def _load_upload(self):
        try:
            self.upload = file_relay.UploadFile(self.edit_file.text().strip(), self.engine.directory)
        except ValueError as exc:
            self.upload = None
            self.lbl_file.setText("")
            self._status(str(exc), ok=False)
            return None
        u = self.upload
        self.lbl_file.setText(f"{u.board_name}: {u.size} B, {len(file_relay.plan_chunks(u.size))} chunks, "
                              f"crc32 {u.crc32:08x}")
        return u

    def _set_progress(self, done, size):
        self.bar.setMaximum(max(size, 1))
        self.bar.setValue(min(done, size))

    def browse(self):
        path, _ = QFileDialog.getOpenFileName(self, "File to send")
        if path:
            self.edit_file.setText(path)
            self._load_upload()

    def start(self):
        """OUTPUT_ENABLE, then the whole transfer; pressed (as STOP) while it runs: stop and CANCEL."""
        if self.busy():
            self.worker.stop()
            self._status("stopping...")
            return False
        u = self._load_upload()
        if u is None:
            return False
        try:
            enable = file_relay.output_enable_command(self.edit_my_ip.text().strip())
        except ValueError as exc:
            self._status(str(exc), ok=False)
            return False
        if not self._send(enable, "OUTPUT_ENABLE"):
            return False
        self._set_progress(0, u.size)
        tag = self.spin_tag.value()

        def make_job(worker):
            def progress(done, size):
                if done is not None:
                    worker.progress.emit(done, size)
            return file_relay.AutoUpload(self.sender.send, u, self.box, self.engine, tag, report=worker.step.emit,
                                         progress=progress)

        self.worker = JobWorker(make_job)
        self.worker.step.connect(self._status)
        self.worker.progress.connect(self._set_progress)
        self.worker.finished_job.connect(self._start_done)
        self.btn_start.setText("STOP")
        self.worker.start()
        return True

    def _start_done(self, ok, message):
        self.btn_start.setText("START")
        self._status(message, ok)

    def closeEvent(self, event):  # noqa: N802 - Qt name
        if self.listener is not None:
            self.listener.runs = False
            self.listener.wait(2000)
        super().closeEvent(event)


class DownlinkWindow(_DataWindow):

    def __init__(self, host, port, sender=None, parent=None):
        super().__init__("DOWNLINK", host, port, sender, parent)
        self.resize(640, 220)
        self.edit_dl_file = QLineEdit()
        self.edit_dl_file.setPlaceholderText("file on board, full path (e.g. /cf/inbox/x.bin)")
        self.btn_start = QPushButton("START")
        self.btn_start.setToolTip("The satellite sends this file down (0x08C0); RESEND and DONE follow by "
                                  "themselves (keep the DATA telemetry window open; press STOP to stop)")
        self.btn_start.clicked.connect(self.start)
        self.lbl_received = QLabel("")
        self.lbl_missing = QLabel("")
        self.lbl_crc = QLabel("")

        grid = QGridLayout()
        grid.addWidget(QLabel("Filename"), 0, 0)
        grid.addWidget(self.edit_dl_file, 0, 1)
        grid.addWidget(self.btn_start, 0, 2)
        grid.addWidget(self.lbl_received, 1, 0, 1, 3)
        grid.addWidget(self.lbl_missing, 2, 0, 1, 3)
        grid.addWidget(self.lbl_crc, 3, 0, 1, 3)
        box = QGroupBox("Downlink: get a file on board")
        box.setLayout(grid)
        self._finish_layout(box)
        self.refresh()

    def refresh(self):
        """The received file, from the DATA telemetry window."""
        rx = (file_relay.read_state() or {}).get("receive")
        if not rx:
            self.lbl_received.setText("Received: nothing yet (DATA telemetry window)")
            self.lbl_missing.setText("")
            self.lbl_crc.setText("")
            return
        missing = rx.get("missing") or []
        self.lbl_received.setText(f"Received: {rx['name']} {rx['received']}/{rx['size']} B, {rx['state']}")
        self.lbl_missing.setText(f"Missing: {len(missing)} range(s)" if missing else "Missing: none")
        crc = rx.get("file_crc")
        self.lbl_crc.setText(f"CRC-32: {crc:08x}" if crc is not None else "CRC-32: -")

    def start(self):
        """START, then RESEND / DONE by themselves; pressed (as STOP) while it runs: stop."""
        if self.busy():
            self.worker.stop()
            return False
        path = self.edit_dl_file.text().strip()
        try:
            file_rx.start_command(path)  # checks the name
        except ValueError as exc:
            self._status(str(exc), ok=False)
            return False
        self.worker = JobWorker(lambda w: file_relay.AutoDownlink(self.sender.send, path, report=w.step.emit))
        self.worker.step.connect(self._step)
        self.worker.finished_job.connect(self._start_done)
        self.btn_start.setText("STOP")
        self.worker.start()
        return True

    def _step(self, text):
        self._status(text)
        self.refresh()

    def _start_done(self, ok, message):
        self.btn_start.setText("START")
        self.refresh()
        self._status(message, ok)


class FileRelayCommand(QDialog):
    """The DATA chooser: UPLINK, DOWNLINK or RELAY, each in its own window."""

    def __init__(self, host, port, sender_factory=None, listen=True, parent=None):
        super().__init__(parent)
        self.host, self.port = host, port
        self.sender_factory = sender_factory
        self.listen = listen
        self.windows = {}
        self.setWindowTitle(gs_instance.title("DATA"))
        self.resize(320, 220)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("DATA: choose a transfer"))
        self.buttons = {}
        tips = {"UPLINK": "Send a ground file to /cf/inbox on board",
                "DOWNLINK": "Get a file on board down to this station",
                "RELAY": "Send a ground file to /cf/relay; the satellite sends it on to another station"}
        for mode in MODES:
            button = QPushButton(mode)
            button.setToolTip(tips[mode])
            button.setAutoDefault(False)
            button.setMinimumHeight(40)
            button.clicked.connect(lambda _=False, m=mode: self.open(m))
            layout.addWidget(button)
            self.buttons[mode] = button
        close = QPushButton("Close")
        close.setAutoDefault(False)
        close.clicked.connect(self.close)
        layout.addStretch(1)
        layout.addWidget(close)

    def _sender(self):
        return self.sender_factory() if self.sender_factory else None

    def open(self, mode):
        window = self.windows.get(mode)
        if window is None or window.closed:
            if mode == "DOWNLINK":
                window = DownlinkWindow(self.host, self.port, self._sender())
            else:
                engine = file_relay.RELAY if mode == "RELAY" else file_relay.UPLOAD
                window = UplinkWindow(self.host, self.port, engine, self._sender(), listen=self.listen)
            self.windows[mode] = window
        window.show()
        window.raise_()
        return window

    def closeEvent(self, event):  # noqa: N802 - Qt name
        for window in self.windows.values():
            window.close()
        super().closeEvent(event)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="DATA commands")
    parser.add_argument("--address", "--host", dest="host", default="127.0.0.1")  # --address: Command System row
    parser.add_argument("--port", type=int, default=1234)
    parser.add_argument("--mode", choices=[m.lower() for m in MODES], help="open this window directly")
    args, _ = parser.parse_known_args(argv)  # the Command System also passes --title, --pktid, ...
    return args


if __name__ == "__main__":
    args = parse_args()
    app = QApplication(sys.argv)
    chooser = FileRelayCommand(args.host, args.port)
    if args.mode:
        chooser.open(args.mode.upper())
    else:
        chooser.show()
        chooser.raise_()
    sys.exit(app.exec_())
