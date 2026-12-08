"""Data windows ("Data" in the Command and Telemetry Systems): Subsystems/cmdGui/FileRelayCommand.py
(uplink START on top, downlink DL_START below) and Subsystems/tlmGUI/FileRelayTelemetry.py
(Transmit above Receive), with lib_sdls/file_relay.py behind them.

The automatic uplink (file_relay.AutoUpload) runs against FakeRelay, a small model of the
satellite's relay engine (file_ul_my.c): START, DATA, END, STATUS, CANCEL and the status it
sends back. The windows are built with small PyQt5 / zmq stand-ins (no display needed)."""

import contextlib
import json
import os
import pathlib
import random
import runpy
import socket
import sys
import tempfile
import types
import unittest
import zlib

from sat_reference import sat_tc_extract_packet
from test_file_rx import file_segments, seg_packet
from test_groundsystem import REPO
from test_sdlp_link import private_link

sys.path.insert(0, str(REPO / "lib_sdls"))
import file_relay  # noqa: E402
import file_rx  # noqa: E402
import sdlp_link  # noqa: E402

CMD_PAGE = REPO / "Subsystems" / "cmdGui" / "FileRelayCommand.py"
TLM_PAGE = REPO / "Subsystems" / "tlmGUI" / "FileRelayTelemetry.py"


def status_packet(state=1, name="/cf/relay/x.bin", size=5000, received=0, expected=0, file_crc=0,
                  gaps=(), total=None, tag=2):
    """Relay status 0x08C2 as FILE_UL_SendStatus builds it (README 3.2)."""
    p = bytearray(360)
    p[0:2] = (0x08C2).to_bytes(2, "big")
    p[2:4] = b"\xc0\x00"
    p[4:6] = (360 - 7).to_bytes(2, "big")
    b = 16
    p[b], p[b + 1], p[b + 2], p[b + 3] = state, 1, tag, len(gaps)
    for i, v in enumerate((size, received, expected, file_crc, len(gaps) if total is None else total)):
        p[b + 4 + 4 * i : b + 8 + 4 * i] = v.to_bytes(4, "big")
    p[b + 24 : b + 24 + len(name)] = name.encode()
    for k, (off, length) in enumerate(gaps):
        p[b + 88 + 8 * k : b + 92 + 8 * k] = off.to_bytes(4, "big")
        p[b + 92 + 8 * k : b + 96 + 8 * k] = length.to_bytes(4, "big")
    return bytes(p)


# ---------------------------------------------------------------- PyQt5 / zmq stand-ins


class _Signal:
    def __init__(self):
        self.slots = []

    def connect(self, slot):
        self.slots.append(slot)

    def emit(self, *args):
        for slot in self.slots:
            slot(*args)


class _SignalAttr:
    def __set_name__(self, owner, name):
        self.key = "_sig_" + name

    def __get__(self, obj, owner):
        return self if obj is None else obj.__dict__.setdefault(self.key, _Signal())


class _Widget:
    """Any widget or layout: keeps text / value, accepts every other call."""

    clicked = _SignalAttr()
    valueChanged = _SignalAttr()

    def __init__(self, *args, **kwargs):
        self._text = args[0] if args and isinstance(args[0], str) else ""
        self._value = 0
        self._max = 100
        self._enabled = True

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return lambda *a, **k: None

    def setText(self, text):
        self._text = text

    def text(self):
        return self._text

    setPlainText, toPlainText = setText, text

    def setValue(self, value):
        self._value = value
        self.valueChanged.emit(value)

    def value(self):
        return self._value

    def setMaximum(self, value):
        self._max = value

    def maximum(self):
        return self._max

    def setReadOnly(self, flag):
        self._read_only = flag

    def isReadOnly(self):
        return getattr(self, "_read_only", False)

    def setEnabled(self, flag):
        self._enabled = flag

    def isEnabled(self):
        return self._enabled

    def click(self):
        self.clicked.emit()


class _QComboBox(_Widget):
    currentIndexChanged = _SignalAttr()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.items, self._index = [], -1

    def addItem(self, text):
        self.items.append(text)
        if self._index < 0:
            self._index = 0

    def currentIndex(self):
        return self._index

    def currentText(self):
        return self.items[self._index]

    def setCurrentIndex(self, index):
        self._index = index
        self.currentIndexChanged.emit(index)


class _QDialog(_Widget):
    def closeEvent(self, event):
        pass


class _QThread:
    finished = _SignalAttr()

    def __init__(self):
        self._running = False

    def start(self):  # synchronous in tests: run() completes before start() returns
        self._running = True
        self.run()
        self._running = False

    def isRunning(self):
        return self._running

    def wait(self, *_):
        return True


class _QFileDialog:
    next_path = ""

    @classmethod
    def getOpenFileName(cls, *_):
        return cls.next_path, ""

    @classmethod
    def getExistingDirectory(cls, *_):
        return cls.next_path


@contextlib.contextmanager
def qt_stubs():
    qtcore = types.ModuleType("PyQt5.QtCore")
    qtcore.QThread, qtcore.pyqtSignal = _QThread, lambda *_: _SignalAttr()
    qtwidgets = types.ModuleType("PyQt5.QtWidgets")
    for name in ("QGridLayout", "QGroupBox", "QHBoxLayout", "QLabel", "QLineEdit", "QPlainTextEdit",
                 "QProgressBar", "QPushButton", "QSpinBox", "QVBoxLayout", "QApplication"):
        setattr(qtwidgets, name, type(name, (_Widget,), {}))
    qtwidgets.QDialog, qtwidgets.QFileDialog, qtwidgets.QComboBox = _QDialog, _QFileDialog, _QComboBox
    pyqt5 = types.ModuleType("PyQt5")
    pyqt5.QtCore, pyqt5.QtWidgets = qtcore, qtwidgets
    zmq = types.ModuleType("zmq")
    zmq.SUB, zmq.SUBSCRIBE = 2, 6
    zmq.Context = lambda: types.SimpleNamespace(
        socket=lambda *_: types.SimpleNamespace(connect=lambda *_: None, setsockopt_string=lambda *_: None))
    stubs = {"PyQt5": pyqt5, "PyQt5.QtCore": qtcore, "PyQt5.QtWidgets": qtwidgets, "zmq": zmq}
    saved = {name: sys.modules.get(name) for name in stubs}
    sys.modules.update(stubs)
    try:
        yield
    finally:
        for name, module in saved.items():
            if module is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = module


def load(page):
    with qt_stubs():
        return types.SimpleNamespace(**runpy.run_path(str(page), run_name="file_relay_page"))


# ---------------------------------------------------------------- pure logic


class CommandBytesTest(unittest.TestCase):
    @staticmethod
    def xor(packet):
        x = 0
        for byte in packet:
            x ^= byte
        return x

    def test_relay_start(self):
        p = file_relay.relay_start_command("nasa2.jpg", 123456, 0xCAFEBABE, 2)
        self.assertEqual(len(p), 84)  # README: relay START is 84 B
        self.assertEqual((p[:2], p[6]), (b"\x18\xc3", 1))
        self.assertEqual(p[8:72], b"/cf/relay/nasa2.jpg".ljust(64, b"\0"))
        self.assertEqual(p[72:80], (123456).to_bytes(4, "big") + bytes.fromhex("cafebabe"))
        self.assertEqual(p[80:], bytes([2, 0, 0, 0]))
        self.assertEqual(self.xor(p), 0xFF)

    def test_data_end_status_cancel(self):
        p = file_relay.data_command(1920, b"x" * 960)
        self.assertEqual((len(p), p[6], p[8:12], p[12:14], p[14:16]),
                         (16 + 960, 2, (1920).to_bytes(4, "big"), (960).to_bytes(2, "big"), b"\0\0"))
        for build, cc in ((file_relay.end_command, 3), (file_relay.status_command, 4),
                          (file_relay.cancel_command, 5)):
            self.assertEqual((len(build()), build()[:2], build()[6]), (8, b"\x18\xc3", cc))
        for bad in ((100, b"x"), (0, b""), (0, b"x" * 961)):
            with self.subTest(bad=bad[0]), self.assertRaises(ValueError):
                file_relay.data_command(*bad)

    def test_downlink_start(self):
        p = file_rx.start_command("/cf/relay/nasa2.jpg")
        self.assertEqual(len(p), 72)  # README 2.2: downlink START is 72 B
        self.assertEqual((p[:2], p[6]), (b"\x18\xc0", 1))
        self.assertEqual(p[8:], b"/cf/relay/nasa2.jpg".ljust(64, b"\0"))
        self.assertEqual(self.xor(p), 0xFF)
        self.assertEqual(file_rx.start_command("/" + "a" * 62)[8:71], b"/" + b"a" * 62)  # 63 B + NUL
        for bad in ("", "x.bin", "/" + "a" * 63):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                file_rx.start_command(bad)

    def test_output_enable(self):
        p = file_relay.output_enable_command("10.0.0.5")
        self.assertEqual((len(p), p[:2], p[6], p[8:]), (24, b"\x18\x80", 6, b"10.0.0.5".ljust(16, b"\0")))


class PlanTest(unittest.TestCase):
    def test_all_chunks_or_only_the_gaps(self):
        self.assertEqual(file_relay.plan_chunks(2000), [0, 960, 1920])
        self.assertEqual(file_relay.plan_chunks(5000, [(960, 960), (3840, 1160)]), [960, 3840, 4800])
        self.assertEqual(file_relay.plan_chunks(5000, [(1000, 10)]), [960])  # a gap inside a chunk

    def test_gaps_only_for_the_same_file_still_receiving(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "x.bin"
            path.write_bytes(bytes(5000))
            u = file_relay.UploadFile(path)
            status = file_rx.parse_status(status_packet(gaps=[(960, 960)]))
            self.assertEqual(file_relay.gaps_for(u, status), [(960, 960)])
            self.assertIsNone(file_relay.gaps_for(u, dict(status, state="COMPLETE")))
            self.assertIsNone(file_relay.gaps_for(u, dict(status, name="/cf/relay/y.bin")))
            self.assertIsNone(file_relay.gaps_for(u, None))

    def test_upload_file_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            (d / "fifteen_chars_x").write_bytes(b"x")
            (d / "empty.bin").write_bytes(b"")
            for name in ("fifteen_chars_x", "empty.bin", "missing.bin"):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    file_relay.UploadFile(d / name)
            (d / "ok.bin").write_bytes(b"hello")
            u = file_relay.UploadFile(d / "ok.bin")
            self.assertEqual((u.board_name, u.size, u.crc32), ("/cf/relay/ok.bin", 5, zlib.crc32(b"hello")))

    def test_parse_status(self):
        s = file_rx.parse_status(status_packet(state=3, size=9000, received=9000, expected=0x11, file_crc=0x11,
                                               gaps=[(0, 960), (1920, 5)], total=7))
        self.assertEqual((s["state"], s["size"], s["received"], s["total_gaps"], s["gaps"], s["dest_tag"]),
                         ("COMPLETE", 9000, 9000, 7, [(0, 960), (1920, 5)], 2))
        self.assertIsNone(file_rx.parse_status(seg_packet(0x08C3, 0, 1, 2, 0, 1, 0, b"x")))

    def test_state_file_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "state.json"
            self.assertIsNone(file_relay.read_state(path))
            file_relay.write_state({"time": 1, "transmit": None, "receive": None}, path)
            self.assertEqual(file_relay.read_state(path)["time"], 1)
            path.write_text("{broken")
            self.assertIsNone(file_relay.read_state(path))


# ---------------------------------------------------------------- automatic uplink


class FakeRelay:
    """The relay engine as file_ul_my.c runs it, answering into a StatusBox.

    lose: chunk offsets dropped the first time they are sent. verify: "now" puts COMPLETE
    right after VERIFYING, "ask" only on the next STATUS, "fail" ends in FAILED.
    busy: another file already RECEIVING (START is refused)."""

    STATES = {"IDLE": 0, "RECEIVING": 1, "VERIFYING": 2, "COMPLETE": 3, "FAILED": 4}

    def __init__(self, box, lose=(), verify="now", busy=None, silent=False, partial=None):
        self.box, self.lose, self.verify, self.silent = box, set(lose), verify, silent
        self.packets = []
        self.state, self.name, self.size, self.crc, self.have = "IDLE", "", 0, 0, set()
        if busy:
            self.state, self.name, self.size = "RECEIVING", busy, 9999
        if partial:  # an earlier try of the same file left these chunks on board
            self.state, (self.name, self.size, self.crc, self.have) = "RECEIVING", partial

    def chunks(self):
        return set(range(0, self.size, file_relay.CHUNK))

    def status(self):
        if self.silent:
            return
        gaps = [(o, min(file_relay.CHUNK, self.size - o)) for o in sorted(self.chunks() - self.have)]
        received = sum(min(file_relay.CHUNK, self.size - o) for o in self.have)
        packet = status_packet(self.STATES[self.state], self.name, self.size, received, self.crc,
                               self.crc if self.state == "COMPLETE" else 0, gaps[:32], total=len(gaps))
        self.box.put(file_rx.parse_status(packet))

    def send(self, packet):
        self.packets.append(packet)
        mid, cc = int.from_bytes(packet[:2], "big"), packet[6]
        assert mid == file_relay.FILE_RELAY_CMD_MID, hex(mid)
        p = packet[8:]
        if cc == 1 and self.state not in ("RECEIVING", "VERIFYING"):
            self.state, self.name = "RECEIVING", p[:64].split(b"\0")[0].decode()
            self.size, self.crc = int.from_bytes(p[64:68], "big"), int.from_bytes(p[68:72], "big")
            self.have = set()
        elif cc == 2 and self.state == "RECEIVING":
            off = int.from_bytes(p[:4], "big")
            if off in self.lose:
                self.lose.discard(off)
            else:
                self.have.add(off)
        elif cc == 3:
            if self.state == "RECEIVING" and self.have == self.chunks():
                self.state = "VERIFYING"
            self.status()
            if self.state == "VERIFYING" and self.verify != "ask":
                self.state = "FAILED" if self.verify == "fail" else "COMPLETE"
                self.status()
        elif cc == 4:
            if self.state == "VERIFYING":
                self.state = "COMPLETE"
            self.status()
        elif cc == 5:
            self.state = "IDLE"
            self.status()
        return None

    def ccs(self):
        return [p[6] for p in self.packets]

    def close(self):
        pass


class AutoUploadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: [f.unlink() for f in self.tmp.iterdir()] and None)
        self.content = random.Random(4).randbytes(5000)  # 6 chunks
        path = self.tmp / "up.bin"
        path.write_bytes(self.content)
        self.upload = file_relay.UploadFile(path)
        self.box = file_relay.StatusBox()
        self.steps = []
        wait = file_relay.STATUS_WAIT
        file_relay.STATUS_WAIT = 0.3
        self.addCleanup(setattr, file_relay, "STATUS_WAIT", wait)

    def run_upload(self, sat, stop_after=None):
        job = file_relay.AutoUpload(sat.send, self.upload, 2, self.box, report=self.steps.append,
                                    sleep=lambda _: None)
        if stop_after is not None:
            send = sat.send

            def counting(packet):
                if len(sat.packets) == stop_after:
                    job.stop()
                return send(packet)
            job.send = counting
        return job.run()

    def test_clean_upload_start_data_end(self):
        sat = FakeRelay(self.box)
        ok, msg = self.run_upload(sat)
        self.assertTrue(ok, msg)
        self.assertEqual(sat.ccs(), [1, 4] + [2] * 6 + [3])
        self.assertEqual(sat.packets[0], file_relay.relay_start_command("up.bin", 5000, zlib.crc32(self.content), 2))
        self.assertEqual(b"".join(p[16:] for p in sat.packets[2:8]), self.content)
        self.assertEqual(sat.state, "COMPLETE")
        self.assertIn("uploaded and checked on board", msg)
        self.assertIn("DATA 6/6", self.steps)

    def test_lost_chunks_are_sent_again_until_complete(self):
        sat = FakeRelay(self.box, lose={960, 3840})
        ok, msg = self.run_upload(sat)
        self.assertTrue(ok, msg)
        self.assertEqual(sat.ccs(), [1, 4] + [2] * 6 + [3, 2, 2, 3])
        self.assertEqual([int.from_bytes(p[8:12], "big") for p in sat.packets[9:11]], [960, 3840])

    def test_waits_for_the_check_on_board(self):
        sat = FakeRelay(self.box, verify="ask")  # COMPLETE only comes on a STATUS
        ok, msg = self.run_upload(sat)
        self.assertTrue(ok, msg)
        self.assertEqual(sat.ccs()[-2:], [3, 4])
        self.assertIn("all data on board, satellite is checking the file", self.steps)

    def test_part_left_by_an_earlier_try_is_completed(self):
        crc = zlib.crc32(self.content)
        sat = FakeRelay(self.box, partial=("/cf/relay/up.bin", 5000, crc, {0, 960, 1920, 2880}))
        ok, msg = self.run_upload(sat)
        self.assertTrue(ok, msg)
        self.assertEqual(sat.ccs(), [1, 4, 2, 2, 3])  # START refused, the part is resumed
        self.assertEqual([int.from_bytes(p[8:12], "big") for p in sat.packets[2:4]], [3840, 4800])

    def test_busy_with_another_file(self):
        sat = FakeRelay(self.box, busy="/cf/relay/other.bin")
        ok, msg = self.run_upload(sat)
        self.assertFalse(ok)
        self.assertEqual(msg, "satellite busy: /cf/relay/other.bin is still being uploaded")
        self.assertEqual(sat.ccs(), [1, 4])

    def test_check_fails_on_board(self):
        ok, msg = self.run_upload(FakeRelay(self.box, verify="fail"))
        self.assertFalse(ok)
        self.assertEqual(msg, "/cf/relay/up.bin did not check out on board: START again")

    def test_no_status_means_no_telemetry(self):
        sat = FakeRelay(self.box, silent=True)
        ok, msg = self.run_upload(sat)
        self.assertFalse(ok)
        self.assertIn("no relay status from the satellite", msg)
        self.assertEqual(sat.ccs(), [1, 4, 4, 4, 4])  # STATUS asked again, then given up

    def test_stop_cancels_on_board(self):
        sat = FakeRelay(self.box)
        ok, msg = self.run_upload(sat, stop_after=4)  # during DATA
        self.assertFalse(ok)
        self.assertEqual(msg, "stopped: upload cancelled on board")
        self.assertEqual(sat.ccs()[-1], 5)
        self.assertEqual(sat.state, "IDLE")

    def test_no_crc_in_the_steps(self):
        sat = FakeRelay(self.box, lose={0})
        ok, msg = self.run_upload(sat)
        for text in self.steps + [msg]:
            self.assertNotIn("crc", text.lower())


# ---------------------------------------------------------------- windows


class WindowBase(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(private_link())
        self.tmp = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.state = self.tmp / "state.json"
        old = os.environ.get("GS_FILE_RELAY_STATE")
        os.environ["GS_FILE_RELAY_STATE"] = str(self.state)
        self.addCleanup(lambda: os.environ.__setitem__("GS_FILE_RELAY_STATE", old) if old is not None
                        else os.environ.pop("GS_FILE_RELAY_STATE", None))


class CommandWindowTest(WindowBase):
    def setUp(self):
        super().setUp()
        self.mod = load(CMD_PAGE)
        self.box = file_relay.StatusBox()
        self.sat = FakeRelay(self.box)
        self.page = self.mod.FileRelayCommand("127.0.0.1", 1234, sender=self.sat, status_box=self.box)
        self.content = random.Random(3).randbytes(5000)
        self.file = self.tmp / "relay.bin"
        self.file.write_bytes(self.content)
        self.page.edit_file.setText(str(self.file))

    def test_only_browse_start_and_dl_start(self):
        source = CMD_PAGE.read_text()
        buttons = [line.split('QPushButton("')[1].split('"')[0] for line in source.splitlines()
                   if 'QPushButton("' in line]
        self.assertEqual(buttons, ["Browse...", "START", "DL_START", "Close"])
        for gone in ("OUTPUT_ENABLE", "ADD_DEST", "REMOVE_DEST", "RESEND", "DONE", "Refresh", "CANCEL"):
            self.assertNotIn(f'"{gone}"', source)
        self.assertLess(source.index("layout.addWidget(up_box)"), source.index("layout.addWidget(down_box)"))
        self.assertIn('self.setWindowTitle(gs_instance.title("Data"))', source)

    def test_no_crc_shown(self):
        source = CMD_PAGE.read_text()
        self.assertNotIn("CRC-32", source)
        self.assertNotIn("edit_crc", source)
        self.page.btn_browse.setText("Browse...")
        _QFileDialog.next_path = str(self.file)
        self.page.btn_browse.click()
        self.assertEqual(self.page.lbl_file.text(), "/cf/relay/relay.bin: 5000 B, 6 chunks")

    def test_start_sends_the_whole_file_and_ends_by_itself(self):
        page = self.page
        page.btn_start.click()  # the worker runs to the end inside click() with the Qt stand-ins
        self.assertEqual(self.sat.ccs(), [1, 4] + [2] * 6 + [3])
        self.assertEqual(self.sat.state, "COMPLETE")
        self.assertEqual(page.btn_start.text(), "START")
        self.assertEqual(page.lbl_status.text(), "/cf/relay/relay.bin uploaded and checked on board (5000 B)")

    def test_start_with_losses(self):
        self.sat.lose = {1920}
        self.page.btn_start.click()
        self.assertEqual(self.sat.ccs(), [1, 4] + [2] * 6 + [3, 2, 3])
        self.assertIn("uploaded and checked on board", self.page.lbl_status.text())

    def test_bad_file_name_is_refused_before_sending(self):
        bad = self.tmp / "a_name_too_long.bin"
        bad.write_bytes(b"x")
        self.page.edit_file.setText(str(bad))
        self.page.btn_start.click()
        self.assertEqual(self.sat.packets, [])
        self.assertIn("must be 1 to 14 bytes", self.page.lbl_status.text())

    def test_dl_start_sends_the_file_name(self):
        page = self.page
        sent = []
        page.sender = types.SimpleNamespace(send=lambda p: sent.append(p), close=lambda: None)
        page.edit_dl_file.setText("  /cf/msn_param.txt ")
        page.btn_dl_start.click()
        self.assertEqual(sent, [file_rx.start_command("/cf/msn_param.txt")])
        self.assertIn("DL_START /cf/msn_param.txt sent", page.lbl_status.text())
        page.edit_dl_file.setText("msn_param.txt")  # not a full path: refused before sending
        page.btn_dl_start.click()
        self.assertEqual(len(sent), 1)
        self.assertIn("full path", page.lbl_status.text())

    def test_command_system_opens_the_window(self):
        source = (REPO / "Subsystems" / "cmdGui" / "CommandSystem.py").read_text()
        self.assertIn('self._open_tool("FileRelayCommand.py", "Data")', source)
        self.assertIn('QPushButton("Data", self.layout_widget_3)', source)
        self.assertNotIn('QPushButton("File"', source)


class TelemetryWindowTest(WindowBase):
    def setUp(self):
        super().setUp()
        self.mod = load(TLM_PAGE)
        self.out = self.tmp / "received"
        self.page = self.mod.FileRelayTelemetry((), out_dir=self.out, dest_tag=2)
        self.addCleanup(self.page.receiver.close)
        self.content = random.Random(5).randbytes(20_000)

    def test_transmit_above_receive_without_crc_or_missing(self):
        source = TLM_PAGE.read_text()
        self.assertLess(source.index("layout.addWidget(tx_box)"), source.index("layout.addWidget(rx_box)"))
        self.assertIn('self.setWindowTitle(gs_instance.title("Data"))', source)
        for gone in ('"CRC-32"', '"Missing"', "tx_crc", "rx_crc", "tx_gaps", "rx_gaps", "gap_list"):
            self.assertNotIn(gone, source)

    def test_transmit_shows_the_relay_status(self):
        self.page.handle_packet(status_packet(state=1, name="/cf/relay/up.bin", size=9600, received=7680,
                                              expected=0xABCD, gaps=[(960, 960), (5760, 960)]))
        self.assertEqual(self.page.tx_state.text(), "RECEIVING")
        self.assertEqual(self.page.tx_bytes.text(), "7680 / 9600 B")
        self.assertEqual((self.page.tx_bar.maximum(), self.page.tx_bar.value()), (9600, 7680))
        self.page.handle_packet(status_packet(state=3, name="/cf/relay/up.bin", size=9600, received=9600,
                                              expected=0xABCD, file_crc=0xABCD))
        self.assertEqual(self.page.tx_state.text(), "COMPLETE")
        self.assertEqual(json.loads(self.state.read_text())["transmit"]["state"], "COMPLETE")

    def test_receive_saves_the_file(self):
        for packet in file_segments("down.bin", self.content):
            self.page.handle_packet(packet)
        self.assertEqual((self.out / "down.bin").read_bytes(), self.content)
        self.assertEqual(self.page.rx_state.text(), "COMPLETE")
        self.assertEqual(self.page.rx_saved.text(), str(self.out / "down.bin"))
        self.assertIn("START 1, DATA 20, END 1", self.page.rx_segments.text())

    def test_receive_with_losses_and_other_tags_ignored(self):
        segs = file_segments("gap.bin", self.content)
        for packet in segs[:5] + segs[8:]:  # 3 DATA segments lost
            self.page.handle_packet(packet)
        self.assertEqual(self.page.rx_state.text(), "RECEIVING")
        self.assertEqual(self.page.rx_bytes.text(), "16928 / 20000 B")
        self.page.spin_tag.setValue(3)  # now only DestTag 3
        self.page.handle_packet(file_segments("x.bin", b"abc", dest_tag=2)[0])
        self.assertEqual(self.page.receiver.name, "gap.bin")

    def test_file_that_does_not_match_is_shown_as_failed(self):
        segs = file_segments("bad.bin", self.content)
        end = bytearray(segs[-1])
        end[28:32] = b"\0\0\0\1"  # END with another file's checksum
        for packet in segs[:-1] + [bytes(end)]:
            self.page.handle_packet(packet)
        self.assertEqual(self.page.rx_state.text(), "FAILED (file does not match)")
        self.assertNotIn("CRC", self.page.rx_state.text())

    def test_receive_saves_a_downlink_file_with_dest_tag_0(self):
        down = file_segments("asked.bin", self.content, dest_tag=0, mid=file_rx.FILE_DL_SEG_TLM_MID)
        for packet in down:  # DestTag 2 set: the 0x08C0 file is not ours
            self.page.handle_packet(packet)
        self.assertEqual(self.page.rx_state.text(), "waiting for START")
        self.page.spin_tag.setValue(0)
        for packet in down:
            self.page.handle_packet(packet)
        self.assertEqual((self.out / "asked.bin").read_bytes(), self.content)
        self.assertEqual(self.page.rx_file.text(), "asked.bin (20000 B, downlink 0x8c0)")

    def test_subscriptions_from_the_telemetry_system(self):
        sub = self.mod.subscriptions
        self.assertEqual(sub("GroundSystem.0x8c2"),
                         ["GroundSystem.Spacecraft1.TelemetryPackets.0x8c2",
                          "GroundSystem.Spacecraft1.TelemetryPackets.0x8c0",
                          "GroundSystem.Spacecraft1.TelemetryPackets.0x8c3"])

    def test_listed_in_the_telemetry_pages(self):
        rows = (REPO / "Subsystems" / "tlmGUI" / "telemetry-pages.txt").read_text()
        self.assertIn("Data,                      FileRelayTelemetry.py,   0x8C2,   null", rows)
        self.assertNotIn("\nFile,", rows)


if __name__ == "__main__":
    unittest.main()
