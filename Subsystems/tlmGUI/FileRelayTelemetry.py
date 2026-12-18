#!/usr/bin/env python3
"""DATA telemetry: the file being sent down, saved to the output folder
(lib_sdls/file_rx.FileReceiver).

    0x08C0  downlink asked with START (DATA command, DOWNLINK): always received
    0x08C3  relay downlink: received only when its DestTag is this station's

ADD_DEST / REMOVE_DEST (TO_LAB 0x1880 CC 7 / 8, NEW DEST : this instance's TM port) add or
remove a station as an extra TM destination: a second ground station (e.g. TM 1245) gets no TM,
and so no relayed file, until it is added. Sent as TC to SAT : --sat-port (1234). SAT starts as
the satellite IP this Ground System detected (RoutingService, the TM source address:
gs_instance.spacecraft_file), 127.0.0.1 until it detects one, or --sat when given; it can be
changed by hand. The main station (TM 1235) gets the TM from OUTPUT_ENABLE already and must not
be added (it would get every frame twice).

The relay status 0x08C2 is not shown here (the RELAY command window has its own progress)
but goes into the state file like the received file.

Opened from the Telemetry System main page ("DATA"). Packets come from RoutingService
over zmq, already joined across TM frames. The display writes a small state file
(lib_sdls/file_relay.state_path) that the DATA command windows read: DOWNLINK START follows
the file there and sends RESEND and DONE by itself.
"""

import argparse
import ipaddress
import os
import sys
import time
from pathlib import Path

import zmq
from PyQt5.QtCore import QThread, QTimer, pyqtSignal
from PyQt5.QtWidgets import (QApplication, QDialog, QFileDialog, QGridLayout, QGroupBox, QHBoxLayout, QLabel,
                             QLineEdit, QProgressBar, QPushButton, QSpinBox, QVBoxLayout)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib_sdls"))
import file_relay  # noqa: E402
import gs_instance  # noqa: E402
import file_rx  # noqa: E402

DEFAULT_OUT = Path.home() / "gs_received"


def subscriptions(sub):
    """zmq topics for 0x08C2, 0x08C0 and 0x08C3 from the --sub the Telemetry System passes
    (GroundSystem[.<spacecraft>.TelemetryPackets].0x8c2)."""
    base = sub.rsplit(".", 1)[0] if sub and sub.count(".") >= 1 else "GroundSystem"
    if base == "GroundSystem":
        base = "GroundSystem.Spacecraft1.TelemetryPackets"
    mids = (file_rx.FILE_RELAY_STATUS_TLM_MID,) + file_rx.SEGMENT_MIDS
    return [f"{base}.{hex(mid)}" for mid in mids]


class TlmReceiver(QThread):
    """zmq subscriber: emits each relay packet."""

    packet = pyqtSignal(bytes)

    def __init__(self, topics):
        super().__init__()
        self.runs = True
        self.context = zmq.Context()
        self.subscriber = self.context.socket(zmq.SUB)
        self.subscriber.connect(gs_instance.ipc_address())
        for topic in topics:
            self.subscriber.setsockopt_string(zmq.SUBSCRIBE, topic)

    def run(self):
        while self.runs:
            if self.subscriber.poll(200):
                _, datagram = self.subscriber.recv_multipart()
                self.packet.emit(datagram)


class FileRelayTelemetry(QDialog):

    def __init__(self, topics=(), out_dir=DEFAULT_OUT, dest_tag=2, state_path=None, sat=(None, 1234),
                 sender=None, parent=None):
        super().__init__(parent)
        # SAT: sat[0], or else the IP the RoutingService detected (followed until SAT is edited).
        self.sat_port, self.sat_auto = sat[1], sat[0] is None
        self.spacecraft = topics[0].split(".")[1] if topics and topics[0].count(".") >= 2 else "Spacecraft1"
        # TC sender made at the first ADD_DEST / REMOVE_DEST (again when SAT changes); a given one is kept
        self.sender, self.sender_given, self.sender_host = sender, sender is not None, None
        self.state_path = state_path
        self.transmit = None  # last relay status
        self.status_count = 0
        self.segment_counts = {file_rx.TYPE_START: 0, file_rx.TYPE_DATA: 0, file_rx.TYPE_END: 0}
        self.setWindowTitle(gs_instance.title("DATA"))
        self.resize(640, 420)

        # --- Receive (0x08C0, 0x08C3) ---
        self.spin_tag = QSpinBox()
        self.spin_tag.setRange(0, 255)
        self.spin_tag.setValue(dest_tag)
        self.spin_tag.setToolTip("Keep only segments for this DestTag "
                                 "on 0x08C3 (the file asked with START, 0x08C0, is always kept)")
        self.spin_tag.valueChanged.connect(self._set_tag)
        self.edit_out = QLineEdit(str(out_dir))
        self.btn_out = QPushButton("Browse...")
        self.btn_out.setAutoDefault(False)
        self.btn_out.clicked.connect(self.browse)
        self.rx_state = QLabel("-")
        self.rx_file = QLabel("-")
        self.rx_bar = QProgressBar()
        self.rx_bytes = QLabel("-")
        self.rx_crc = QLabel("-")
        self.rx_gaps = QLabel("-")
        self.rx_saved = QLabel("-")
        self.rx_segments = QLabel("-")
        out_row = QHBoxLayout()
        out_row.addWidget(self.edit_out, 1)
        out_row.addWidget(self.btn_out)
        rx = QGridLayout()
        rx.addWidget(QLabel("DestTag"), 0, 0)
        rx.addWidget(self.spin_tag, 0, 1)
        rx.addWidget(QLabel("Save to"), 1, 0)
        rx.addLayout(out_row, 1, 1)
        for row, (name, widget) in enumerate((("State", self.rx_state), ("File", self.rx_file),
                                              ("Progress", self.rx_bar), ("Bytes received", self.rx_bytes),
                                              ("CRC-32", self.rx_crc), ("Missing", self.rx_gaps),
                                              ("Saved", self.rx_saved),
                                              ("Segments", self.rx_segments)), start=2):
            rx.addWidget(QLabel(name), row, 0)
            rx.addWidget(widget, row, 1)
        self.edit_sat = QLineEdit(sat[0] or gs_instance.spacecraft_ip(self.spacecraft) or "127.0.0.1")
        self.edit_sat.setToolTip("Satellite IP the ADD_DEST / REMOVE_DEST TC goes to "
                                 "(default: the one this Ground System detected)")
        self.edit_new_dest = QLineEdit("127.0.0.1")
        self.edit_new_dest.setToolTip("IP of the station to add as a TM destination, as the satellite sees it")
        self.tm_port = gs_instance.tm_port()
        self.btn_add_dest = QPushButton("ADD_DEST")
        self.btn_remove_dest = QPushButton("REMOVE_DEST")
        self.btn_add_dest.setToolTip(f"TO_LAB: also send the TM frames to NEW DEST : {self.tm_port} "
                                     "(for a second station; the main station TM 1235 already gets them)")
        self.btn_remove_dest.setToolTip(f"TO_LAB: stop sending the TM frames to NEW DEST : {self.tm_port}")
        for button in (self.btn_add_dest, self.btn_remove_dest):
            button.setAutoDefault(False)
        self.btn_add_dest.clicked.connect(lambda: self.dest(True))
        self.btn_remove_dest.clicked.connect(lambda: self.dest(False))
        self.lbl_dest = QLabel("")
        self.lbl_dest.setWordWrap(True)
        sat_row = QHBoxLayout()
        sat_row.addWidget(self.edit_sat, 1)
        sat_row.addWidget(QLabel(f"TC port {self.sat_port}"))
        dest_row = QHBoxLayout()
        dest_row.addWidget(self.edit_new_dest, 1)
        dest_row.addWidget(QLabel(f"TM port {self.tm_port}"))
        dest_buttons = QHBoxLayout()
        dest_buttons.addWidget(self.btn_add_dest)
        dest_buttons.addWidget(self.btn_remove_dest)
        rx.addWidget(QLabel("SAT"), 10, 0)
        rx.addLayout(sat_row, 10, 1)
        rx.addWidget(QLabel("NEW DEST"), 11, 0)
        rx.addLayout(dest_row, 11, 1)
        rx.addLayout(dest_buttons, 12, 1)
        rx.addWidget(self.lbl_dest, 13, 0, 1, 2)
        self.sat_timer = QTimer(self)  # SAT follows the detected IP until it is edited
        self.sat_timer.timeout.connect(self.follow_detected_sat)
        if self.sat_auto:
            self.sat_timer.start(1000)
        rx_box = QGroupBox(f"Receive: file segments ({', '.join(hex(m) for m in file_rx.SEGMENT_MIDS)})")
        rx_box.setLayout(rx)

        self.btn_close = QPushButton("Close")
        self.btn_close.setAutoDefault(False)
        self.btn_close.clicked.connect(self.close)
        bottom = QHBoxLayout()
        bottom.addStretch(1)
        bottom.addWidget(self.btn_close)

        layout = QVBoxLayout(self)
        layout.addWidget(rx_box)
        layout.addLayout(bottom)

        self.receiver = file_rx.FileReceiver(out_dir, dest_tag=dest_tag, mids=file_rx.SEGMENT_MIDS)
        self.rx_mid = None  # MID of the file being received
        self._show_receive()
        self._write_state()

        self.thread = None
        if topics:
            self.thread = TlmReceiver(topics)
            self.thread.packet.connect(self.handle_packet)
            self.thread.start()

    # --- settings ---

    def _set_tag(self, value):
        self.receiver.dest_tag = value

    def browse(self):
        path = QFileDialog.getExistingDirectory(self, "Save received files to", self.edit_out.text())
        if path:
            self.edit_out.setText(path)
            self.receiver.out_dir = Path(path)  # used from the next START

    # --- packets ---

    def handle_packet(self, packet):
        mid = file_rx.packet_mid(packet)
        if mid == file_rx.FILE_RELAY_STATUS_TLM_MID:
            status = file_rx.parse_status(packet)
            if status is None:
                return
            self.transmit = status
            self.status_count += 1
            self._write_state()
        elif mid in file_rx.SEGMENT_MIDS:
            if self.receiver.state != file_rx.RECEIVING:  # a new file goes to the folder shown now
                self.receiver.out_dir = Path(self.edit_out.text().strip() or DEFAULT_OUT)
            seg = self.receiver.handle_packet(packet)
            if seg is None:
                return
            if seg.type == file_rx.TYPE_START:
                self.rx_mid = seg.mid
            self.segment_counts[seg.type] = self.segment_counts.get(seg.type, 0) + 1
            self._show_receive()
            self._write_state()

    # --- display ---

    def _show_receive(self):
        r = self.receiver
        c = self.segment_counts
        self.rx_segments.setText(f"START {c[file_rx.TYPE_START]}, DATA {c[file_rx.TYPE_DATA]}, "
                                 f"END {c[file_rx.TYPE_END]}")
        if r.state == file_rx.IDLE:
            self.rx_state.setText("waiting for START")
            return
        state = r.state
        if state == file_rx.COMPLETE and not r.verified:
            state += " (END not received: CRC not checked)"
        self.rx_state.setText(state)
        source = {file_rx.FILE_DL_SEG_TLM_MID: "downlink", file_rx.FILE_RELAY_SEG_TLM_MID: "relay"}
        via = f", {source[self.rx_mid]} {hex(self.rx_mid)}" if self.rx_mid in source else ""
        self.rx_file.setText(f"{r.name} ({r.size} B{via})")
        self.rx_bar.setMaximum(max(r.size, 1))
        self.rx_bar.setValue(r.received)
        self.rx_bytes.setText(f"{r.received} / {r.size} B")
        parts = []
        if r.end_crc is not None:
            parts.append(f"END {r.end_crc:08x}")
        if r.file_crc is not None:
            parts.append(f"file {r.file_crc:08x}")
        self.rx_crc.setText(", ".join(parts) or "-")
        gaps = r.missing()
        self.rx_gaps.setText(f"{len(gaps)} range(s)" if gaps else "none")
        if r.state == file_rx.COMPLETE:
            self.rx_saved.setText(str(r.path))
        elif r.state == file_rx.CRC_MISMATCH:
            self.rx_saved.setText(f"not saved, kept as {r.part_path}")
        else:
            self.rx_saved.setText("-")

    def _write_state(self):
        """After every relay packet (about 10 a second during a file): small JSON, atomic."""
        try:
            file_relay.write_state({"time": time.time(), "transmit": self.transmit,
                                    "receive": file_relay.receive_state(self.receiver)}, self.state_path)
        except OSError as exc:
            print(f"File: cannot write {self.state_path or file_relay.state_path()}: {exc}")

    # --- this station as a TM destination ---

    def follow_detected_sat(self):
        """SAT := the IP the RoutingService detected, unless SAT was typed in by hand."""
        if self.edit_sat.isModified():
            self.sat_timer.stop()
            return
        ip = gs_instance.spacecraft_ip(self.spacecraft)
        if ip and ip != self.edit_sat.text():
            self.edit_sat.setText(ip)

    def dest(self, add):
        """ADD_DEST / REMOVE_DEST NEW DEST : this instance's TM port, sent to SAT."""
        ip, name = self.edit_new_dest.text().strip(), "ADD_DEST" if add else "REMOVE_DEST"
        host = self.edit_sat.text().strip()
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return self._dest_status(f"{name} not sent: SAT {host!r} is not an IPv4 address", ok=False)
        build = file_rx.add_dest_command if add else file_rx.remove_dest_command
        try:
            packet = build(ip, self.tm_port)
        except ValueError as exc:
            return self._dest_status(str(exc), ok=False)
        if not self.sender_given and self.sender_host != host:
            if self.sender is not None:
                self.sender.close()
            self.sender, self.sender_host = file_relay.TcSender(host, self.sat_port, source="FileRelayTlm"), host
        error = self.sender.send(packet)
        if error:
            return self._dest_status(f"{name} not sent: {error}", ok=False)
        note = " (TM 1235: if NEW DEST is also the OUTPUT_ENABLE IP, every frame now comes twice)" \
            if add and self.tm_port == gs_instance.DEFAULT_PORT else ""
        return self._dest_status(f"{name} {ip}:{self.tm_port} sent to {host}:{self.sat_port}{note}",
                                 ok=not note)

    def _dest_status(self, text, ok=True):
        print(text)
        self.lbl_dest.setText(text)
        self.lbl_dest.setStyleSheet("color: green;" if ok else "color: red;")
        return ok

    def closeEvent(self, event):  # noqa: N802 - Qt name
        if self.sender is not None:
            self.sender.close()
        if self.thread is not None:
            self.thread.runs = False
            self.thread.wait(2000)
        self.receiver.close()
        super().closeEvent(event)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="DATA telemetry")
    parser.add_argument("--sub", default="GroundSystem")
    parser.add_argument("--out", default=os.environ.get("GS_FILE_RELAY_OUT", str(DEFAULT_OUT)))
    parser.add_argument("--tag", type=int, default=2)
    parser.add_argument("--sat", default=None,
                        help="SAT: satellite address for ADD_DEST / REMOVE_DEST (default: the detected one)")
    parser.add_argument("--sat-port", type=int, default=1234)
    args, _ = parser.parse_known_args(argv)  # the Telemetry System also passes --title, --appid, ...
    return args


if __name__ == "__main__":
    args = parse_args()
    app = QApplication(sys.argv)
    page = FileRelayTelemetry(subscriptions(args.sub), Path(args.out), args.tag, sat=(args.sat, args.sat_port))
    page.show()
    page.raise_()
    sys.exit(app.exec_())
