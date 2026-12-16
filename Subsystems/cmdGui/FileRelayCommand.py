#!/usr/bin/env python3
"""DATA commands: a chooser, then one window for UPLINK, DOWNLINK or RELAY.

    UPLINK    send a ground file to /cf/inbox (FILE_DL upload engine, 0x18C2, status 0x08C1)
              My IP, File, Progress
              OUTPUT_ENABLE  START  DATA  END  STATUS  CANCEL
    DOWNLINK  get a file on board (FILE_DL, 0x18C0, segments 0x08C0)
              My IP, TM port, CRC-32 [Refresh], Received, Filename [START]
              ADD_DEST  DONE  REMOVE_DEST  RESEND
    RELAY     send a ground file to /cf/relay; the satellite sends it on to DestTag
              (relay engine, 0x18C3, status 0x08C2)
              My IP, File, DestTag, Progress
              OUTPUT_ENABLE  START  DATA  END  STATUS  CANCEL

START runs the whole transfer by itself:
    UPLINK / RELAY  START, every DATA chunk, END, then DATA for what the status lists missing
                    and END again, until the status shows COMPLETE (file_relay.AutoUpload;
                    the status comes from RoutingService over zmq). START (shown as STOP)
                    while it runs stops it and CANCELs the transfer on board.
    DOWNLINK        START, then follows the file in the DATA telemetry window: RESEND for the
                    missing ranges when it goes quiet, DONE with the CRC when it is complete
                    (file_relay.AutoDownlink, through the state file that window writes).
The other buttons still send their one command, for stepping through by hand.

Opened from the Command System main page (the "DATA" row). Every command goes through the
same SDLP path as the other pages (sdlp_link.encapsulate_tc -> UDP --host:--port).

    python3 FileRelayCommand.py --address=127.0.0.1 --port=1234 [--mode=uplink|downlink|relay]
"""

import argparse
import sys
import time
from pathlib import Path

from PyQt5.QtCore import QThread, pyqtSignal
from PyQt5.QtWidgets import (QApplication, QDialog, QFileDialog, QGridLayout, QGroupBox, QHBoxLayout, QLabel,
                             QLineEdit, QProgressBar, QPushButton, QSpinBox, QVBoxLayout)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import file_relay  # noqa: E402
import gs_instance  # noqa: E402
import file_rx  # noqa: E402

DEFAULT_TM_PORT = gs_instance.tm_port()  # this instance's RoutingService listens here
MAX_RESENDS = file_rx.FILE_DL_MAX_RESENDS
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


class ChunkSender(QThread):
    """DATA by hand: sends the chunks off the GUI thread (one per 20 ms)."""

    progress = pyqtSignal(int, int)
    done = pyqtSignal(int, str)

    def __init__(self, sender, upload, offsets, mid):
        super().__init__()
        self.sender, self.upload, self.offsets, self.mid = sender, upload, offsets, mid
        self.stop = False

    def run(self):
        sent, error = file_relay.send_chunks(self.sender.send, self.upload, self.offsets, time.sleep,
                                             self.progress.emit, lambda: self.stop, self.mid)
        self.done.emit(sent, error or "")


class _DataWindow(QDialog):
    """What the three windows share: target, sender, status line, Close."""

    def __init__(self, title, host, port, sender=None, parent=None):
        super().__init__(parent)
        self.host, self.port = host, port
        self.sender = sender or file_relay.TcSender(host, port)
        self.worker = None
        self.closed = False  # closed windows are made anew (their socket is closed)
        self.setWindowTitle(gs_instance.title(f"DATA {title}"))
        self.edit_my_ip = QLineEdit("127.0.0.1")
        self.edit_my_ip.setToolTip("This station's IP as the satellite sees it")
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

    def _my_ip(self):
        return self.edit_my_ip.text().strip()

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
        self.chunks = None
        self.box = status_box or file_relay.StatusBox()
        self.resize(640, 300)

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

        self.btn_output_enable = QPushButton("OUTPUT_ENABLE")
        self.btn_start = QPushButton("START")
        self.btn_data = QPushButton("DATA")
        self.btn_end = QPushButton("END")
        self.btn_status = QPushButton("STATUS")
        self.btn_cancel = QPushButton("CANCEL")
        self.btn_output_enable.setToolTip("TO_LAB: send the TM frames to this station (port 1235)")
        self.btn_start.setToolTip("Send the whole file: START, DATA, END and the missing chunks again, "
                                  "until the satellite has checked it (press STOP to stop)")
        self.btn_data.setToolTip("By hand: send the file in 960 B chunks")
        self.btn_end.setToolTip("By hand: all chunks sent, the satellite lists what is missing or checks the CRC")
        self.btn_status.setToolTip("Ask for the status again")
        self.btn_cancel.setToolTip("Drop the transfer on board")
        cmd = engine.cmd_mid
        self.btn_output_enable.clicked.connect(self.output_enable)
        self.btn_start.clicked.connect(self.start)
        self.btn_data.clicked.connect(self.data)
        self.btn_end.clicked.connect(lambda: self._send(file_relay.end_command(cmd), "END"))
        self.btn_status.clicked.connect(lambda: self._send(file_relay.status_command(cmd), "STATUS"))
        self.btn_cancel.clicked.connect(self.cancel)

        grid = QGridLayout()
        rows = [("My IP", self.edit_my_ip), ("File", self.edit_file)]
        if engine.relay:
            rows.append(("DestTag", self.spin_tag))
        rows.append(("Progress", self.bar))
        for row, (name, widget) in enumerate(rows):
            grid.addWidget(QLabel(name), row, 0)
            grid.addWidget(widget, row, 1)
        grid.addWidget(self.btn_browse, 1, 2)
        grid.addWidget(self.lbl_file, len(rows), 0, 1, 3)
        buttons = QHBoxLayout()
        for button in (self.btn_output_enable, self.btn_start, self.btn_data, self.btn_end, self.btn_status,
                       self.btn_cancel):
            buttons.addWidget(button)
        title = ("Relay: send a file on to another station" if engine.relay
                 else f"Uplink: send a file to {engine.directory.rstrip('/')}")
        box = QGroupBox(title)
        box_layout = QVBoxLayout(box)
        box_layout.addLayout(grid)
        box_layout.addLayout(buttons)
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

    def output_enable(self):
        try:
            packet = file_relay.output_enable_command(self._my_ip())
        except ValueError as exc:
            self._status(str(exc), ok=False)
            return False
        return self._send(packet, f"OUTPUT_ENABLE {self._my_ip()}")

    def start(self):
        """The whole transfer; pressed (as STOP) while it runs: stop and CANCEL on board."""
        if self.busy():
            self.worker.stop()
            self._status("stopping...")
            return False
        u = self._load_upload()
        if u is None:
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

    def data(self):
        if self.chunks is not None and self.chunks.isRunning():
            self.chunks.stop = True
            return False
        u = self._load_upload()
        if u is None:
            return False
        offsets = file_relay.plan_chunks(u.size)
        self._status(f"DATA: sending all {len(offsets)} chunk(s)")
        self.btn_data.setText("STOP DATA")
        self.chunks = ChunkSender(self.sender, u, offsets, self.engine.cmd_mid)
        self.chunks.progress.connect(self._chunk_progress)
        self.chunks.done.connect(self._data_done)
        self.chunks.start()
        return True

    def _chunk_progress(self, i, n):
        self._set_progress(i, n)
        self.lbl_status.setText(f"DATA {i}/{n}")

    def _data_done(self, sent, error):
        self.btn_data.setText("DATA")
        if error:
            self._status(f"DATA: {sent} chunk(s) sent, then {error}", ok=False)
        else:
            self._status(f"DATA: {sent} chunk(s) sent. Send END next.")

    def cancel(self):
        if self.busy():
            self.worker.stop()  # the job sends CANCEL as it stops
            return True
        return self._send(file_relay.cancel_command(self.engine.cmd_mid), "CANCEL")

    def closeEvent(self, event):  # noqa: N802 - Qt name
        if self.chunks is not None:
            self.chunks.stop = True
            self.chunks.wait(2000)
        if self.listener is not None:
            self.listener.runs = False
            self.listener.wait(2000)
        super().closeEvent(event)


class DownlinkWindow(_DataWindow):

    def __init__(self, host, port, sender=None, parent=None):
        super().__init__("DOWNLINK", host, port, sender, parent)
        self.resize(640, 300)
        self.missing = []

        self.edit_my_ip.setToolTip("This station's IP as the satellite sees it (ADD_DEST, REMOVE_DEST)")
        self.spin_tm_port = QSpinBox()
        self.spin_tm_port.setRange(1, 65535)
        self.spin_tm_port.setValue(DEFAULT_TM_PORT)
        self.spin_tm_port.setToolTip("UDP port this station gets TM frames on")
        self.edit_crc = QLineEdit()
        self.edit_crc.setPlaceholderText("CRC-32 of the received file (hex)")
        self.lbl_received = QLabel("")
        self.lbl_missing = QLabel("")
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.setToolTip("Read the received file's CRC and missing ranges from the DATA telemetry")
        self.btn_refresh.clicked.connect(self.refresh)

        self.edit_dl_file = QLineEdit()
        self.edit_dl_file.setPlaceholderText("file on board, full path (e.g. /cf/relay/x.bin)")
        self.btn_start = QPushButton("START")
        self.btn_start.setToolTip("The satellite sends this file down (0x08C0); RESEND and DONE follow by "
                                  "themselves (keep the DATA telemetry window open; press STOP to stop)")
        self.btn_start.clicked.connect(self.start)

        self.btn_add_dest = QPushButton("ADD_DEST")
        self.btn_done = QPushButton("DONE")
        self.btn_remove_dest = QPushButton("REMOVE_DEST")
        self.btn_resend = QPushButton("RESEND")
        self.btn_add_dest.setToolTip("TO_LAB: also send the TM frames to My IP : TM port")
        self.btn_done.setToolTip("File received: the satellite compares the CRC and closes the file")
        self.btn_remove_dest.setToolTip("TO_LAB: stop sending the TM frames to My IP : TM port")
        self.btn_resend.setToolTip("Ask for the missing ranges again (up to 64)")
        self.btn_add_dest.clicked.connect(lambda: self.dest(True))
        self.btn_done.clicked.connect(self.done_)
        self.btn_remove_dest.clicked.connect(lambda: self.dest(False))
        self.btn_resend.clicked.connect(self.resend)

        grid = QGridLayout()
        grid.addWidget(QLabel("My IP"), 0, 0)
        grid.addWidget(self.edit_my_ip, 0, 1)
        grid.addWidget(QLabel("TM port"), 1, 0)
        grid.addWidget(self.spin_tm_port, 1, 1)
        grid.addWidget(QLabel("CRC-32"), 2, 0)
        grid.addWidget(self.edit_crc, 2, 1)
        grid.addWidget(self.btn_refresh, 2, 2)
        grid.addWidget(self.lbl_received, 3, 0, 1, 3)
        grid.addWidget(self.lbl_missing, 4, 0, 1, 3)
        dl_row = QHBoxLayout()
        dl_row.addWidget(QLabel("Filename"))
        dl_row.addWidget(self.edit_dl_file, 1)
        dl_row.addWidget(self.btn_start)
        buttons = QHBoxLayout()
        for button in (self.btn_add_dest, self.btn_done, self.btn_remove_dest, self.btn_resend):
            buttons.addWidget(button)
        box = QGroupBox("Downlink: get a file on board")
        box_layout = QVBoxLayout(box)
        box_layout.addLayout(grid)
        box_layout.addLayout(dl_row)
        box_layout.addLayout(buttons)
        self._finish_layout(box)
        self.refresh()

    def refresh(self):
        """The received file's CRC and missing ranges, from the DATA telemetry window."""
        rx = (file_relay.read_state() or {}).get("receive")
        if not rx:
            self.lbl_received.setText("Received: nothing yet (DATA telemetry window)")
            self.lbl_missing.setText("")
            self.missing = []
            return
        self.missing = [tuple(g) for g in rx.get("missing") or []]
        self.lbl_received.setText(f"Received: {rx['name']} {rx['received']}/{rx['size']} B, {rx['state']}")
        self.lbl_missing.setText(f"Missing: {len(self.missing)} range(s)" if self.missing else "Missing: none")
        crc = rx.get("file_crc")
        if crc is not None and rx.get("state") == file_rx.COMPLETE:
            self.edit_crc.setText(f"{crc:08x}")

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

    def dest(self, add):
        build = file_rx.add_dest_command if add else file_rx.remove_dest_command
        try:
            packet = build(self._my_ip(), self.spin_tm_port.value())
        except ValueError as exc:
            self._status(str(exc), ok=False)
            return False
        name = "ADD_DEST" if add else "REMOVE_DEST"
        return self._send(packet, f"{name} {self._my_ip()}:{self.spin_tm_port.value()}")

    def done_(self):
        self.refresh()
        text = self.edit_crc.text().strip().lower().removeprefix("0x")
        try:
            crc = int(text, 16)
            if not 0 <= crc <= 0xFFFFFFFF:
                raise ValueError
        except ValueError:
            self._status("DONE needs the CRC-32 of the received file (8 hex digits)", ok=False)
            return False
        return self._send(file_rx.done_command(crc), f"DONE crc {crc:08x}")

    def resend(self):
        self.refresh()
        if not self.missing:
            self._status("RESEND: nothing is missing", ok=False)
            return False
        ranges = self.missing[:MAX_RESENDS]
        for off, length in ranges:
            if not self._send(file_rx.resend_command(off, length), f"RESEND {off}+{length}"):
                return False
            time.sleep(file_relay.CMD_GAP)
        self._status(f"RESEND: {len(ranges)} range(s) asked again")
        return True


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
