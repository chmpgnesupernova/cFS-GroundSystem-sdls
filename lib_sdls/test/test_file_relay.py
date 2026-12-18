"""DATA windows ("DATA" in the Command and Telemetry Systems): Subsystems/cmdGui/FileRelayCommand.py
(a chooser, then UPLINK, DOWNLINK or RELAY, each running the whole transfer from START) and
Subsystems/tlmGUI/FileRelayTelemetry.py (the received file), with lib_sdls/file_relay.py
behind them.

The windows are built with small PyQt5 / zmq stand-ins (no display needed): the tests
press their buttons, check the commands that go out over UDP as TC frames, and feed
relay packets to the telemetry display."""

import contextlib
import csv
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
        self._modified = False

    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        return lambda *a, **k: None

    def setText(self, text):  # as in Qt: text set by the program is not "modified" (typed by hand)
        self._text = text
        self._modified = False

    def text(self):
        return self._text

    def setModified(self, flag):
        self._modified = flag

    def isModified(self):
        return self._modified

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

    def findChildren(self, *_):
        return []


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


class _QTimer:
    """Fires only when a test calls its slot; start / stop / isActive as in Qt."""

    timeout = _SignalAttr()

    def __init__(self, *_):
        self._active = False

    def start(self, *_):
        self._active = True

    def stop(self):
        self._active = False

    def isActive(self):
        return self._active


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
    qtcore.QThread, qtcore.QTimer, qtcore.pyqtSignal = _QThread, _QTimer, lambda *_: _SignalAttr()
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

    def test_upload_start(self):
        p = file_relay.upload_start_command("up.bin", 5000, 0x01020304)
        self.assertEqual(len(p), 80)  # upload START: no DestTag (84 B is refused on 0x18C2)
        self.assertEqual((p[:2], p[6]), (b"\x18\xc2", 1))
        self.assertEqual(p[8:72], b"/cf/inbox/up.bin".ljust(64, b"\0"))
        self.assertEqual(p[72:80], (5000).to_bytes(4, "big") + bytes([1, 2, 3, 4]))
        self.assertEqual(self.xor(p), 0xFF)
        for build, cc in ((file_relay.end_command, 3), (file_relay.status_command, 4),
                          (file_relay.cancel_command, 5)):
            self.assertEqual((build(0x18C2)[:2], build(0x18C2)[6]), (b"\x18\xc2", cc))
        self.assertEqual(file_relay.data_command(0, b"x", 0x18C2)[:2], b"\x18\xc2")
        self.assertEqual((file_relay.UPLOAD.status_mid, file_relay.RELAY.status_mid), (0x08C1, 0x08C2))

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
        self.spacecraft = self.tmp / "spacecraft.json"  # what RoutingService detected (none yet)
        old_sc = os.environ.get("GS_SPACECRAFT_FILE")
        os.environ["GS_SPACECRAFT_FILE"] = str(self.spacecraft)
        self.addCleanup(lambda: os.environ.__setitem__("GS_SPACECRAFT_FILE", old_sc) if old_sc is not None
                        else os.environ.pop("GS_SPACECRAFT_FILE", None))


class FakeSat:
    """The FILE_DL upload / relay engine and downlink, as far as the windows see it: takes the
    command packets a window sends and answers with statuses into a StatusBox. drop: chunk
    offsets lost the first time they are sent. verify: END goes through VERIFYING first."""

    def __init__(self, box=None, drop=(), verify=False):
        self.box = box or file_relay.StatusBox()
        self.drop, self.verify = set(drop), verify
        self.packets = []
        self.file = None
        self.state = 0  # IDLE

    def close(self):
        pass

    def _status(self, state=None):
        f = self.file or {"name": "", "size": 0, "crc": 0, "have": {}}
        state = self.state if state is None else state
        size, have = f["size"], f["have"]
        gaps = [(o, min(file_relay.CHUNK, size - o)) for o in range(0, size, file_relay.CHUNK) if o not in have]
        received = sum(len(v) for v in have.values())
        data = b"".join(have[o] for o in sorted(have))
        self.box.put({"state": ("IDLE", "RECEIVING", "VERIFYING", "COMPLETE", "FAILED")[state],
                      "name": f["name"], "size": size, "received": received, "expected_crc": f["crc"],
                      "file_crc": zlib.crc32(data) if state == 3 else 0, "total_gaps": len(gaps),
                      "gaps": gaps[:32], "dest_tag": f.get("tag", 0)})

    def send(self, packet):
        self.packets.append(packet)
        mid, cc, body = int.from_bytes(packet[:2], "big"), packet[6], packet[8:]
        if mid not in (0x18C2, 0x18C3) or (self.file is None and cc in (2, 3)):
            return None  # not the engine's, or DATA / END with no transfer open (refused on board)
        if cc == 1:
            self.file = {"name": body[:64].split(b"\0", 1)[0].decode(), "size": int.from_bytes(body[64:68], "big"),
                         "crc": int.from_bytes(body[68:72], "big"), "have": {},
                         "tag": body[72] if len(body) > 72 else 0}
            self.state = 1
        elif cc == 2:
            off, n = int.from_bytes(body[:4], "big"), int.from_bytes(body[4:6], "big")
            if off in self.drop:
                self.drop.discard(off)
            else:
                self.file["have"][off] = body[8:8 + n]
        elif cc == 3:
            if sum(len(v) for v in self.file["have"].values()) < self.file["size"]:
                self._status(1)
            elif self.verify:
                self.state = 3
                self._status(2)
                import threading
                threading.Timer(0.05, self._status).start()
            else:
                self.state = 3
                self._status()
        elif cc == 4:
            self._status()
        elif cc == 5:
            self.state, self.file = 0, None
        return None

    def sent(self, mid):
        return [p for p in self.packets if int.from_bytes(p[:2], "big") == mid]


class AutoUploadTest(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.content = random.Random(4).randbytes(9000)
        (self.tmp / "up.bin").write_bytes(self.content)

    def run_job(self, sat, engine, tag=0):
        u = file_relay.UploadFile(self.tmp / "up.bin", engine.directory)
        steps, progress = [], []
        job = file_relay.AutoUpload(sat.send, u, sat.box, engine, tag, report=steps.append,
                                    progress=lambda d, n: progress.append(d), sleep=lambda _: None)
        return job.run(), steps, progress

    def test_upload_from_one_start_with_a_lost_chunk(self):
        sat = FakeSat(drop={1920})
        (ok, message), steps, progress = self.run_job(sat, file_relay.UPLOAD)
        self.assertTrue(ok, message)
        self.assertIn("/cf/inbox/up.bin uploaded and checked on board (9000 B)", message)
        cmds = [(p[6]) for p in sat.sent(0x18C2)]
        self.assertEqual(cmds[:2], [1, 4])  # START, STATUS
        self.assertEqual(cmds.count(3), 2)  # END, then END again after the lost chunk
        self.assertEqual(len(sat.sent(0x18C2)[0]), 80)
        data = [int.from_bytes(p[8:12], "big") for p in sat.sent(0x18C2) if p[6] == 2]
        self.assertEqual(data, list(range(0, 9000, 960)) + [1920])
        self.assertIn("960 B missing on board, sending again", steps)
        self.assertEqual(progress[-1], 9000)
        self.assertEqual(sat.sent(0x18C3), [])

    def test_relay_waits_for_verifying(self):
        sat = FakeSat(verify=True)
        (ok, message), steps, _ = self.run_job(sat, file_relay.RELAY, tag=7)
        self.assertTrue(ok, message)
        self.assertEqual(sat.file["tag"], 7)
        self.assertEqual(len(sat.sent(0x18C3)[0]), 84)
        self.assertIn("all data on board, satellite is checking the file", steps)

    def test_start_refused_and_stop(self):
        sat = FakeSat()
        sat.send = lambda packet, s=sat: (s.packets.append(packet), s._status(0) if packet[6] == 4 else None)[1]
        (ok, message), _, _ = self.run_job(sat, file_relay.UPLOAD)
        self.assertEqual((ok, message), (False, "START not accepted (UPLINK IDLE)"))
        sat = FakeSat()
        u = file_relay.UploadFile(self.tmp / "up.bin", file_relay.UPLOAD_DIR)
        job = file_relay.AutoUpload(sat.send, u, sat.box, file_relay.UPLOAD, sleep=lambda _: None,
                                    report=lambda text: job.stop() if text.startswith("DATA 8/") else None)
        self.assertEqual(job.run(), (False, "stopped: transfer cancelled on board"))
        self.assertEqual(sat.packets[-1], file_relay.cancel_command(0x18C2))


class AutoDownlinkTest(unittest.TestCase):
    def test_resend_when_quiet_then_done(self):
        clock = [1000.0]
        rx = {"name": "x.bin", "size": 3000, "received": 2000, "missing": [[1000, 1000]], "started": 1000.5,
              "state": "RECEIVING", "file_crc": None}
        reads = []

        def read():
            reads.append(1)
            if len(reads) == 3:
                return {"receive": dict(rx, name="other.bin")}  # someone else's file: not ours
            if len(reads) > 40:
                return {"receive": dict(rx, received=3000, missing=[], state="COMPLETE", file_crc=0xBEEF)}
            return {"receive": rx}

        def sleep(t):
            clock[0] += t

        sent, steps = [], []
        job = file_relay.AutoDownlink(lambda p: sent.append(p), "/cf/x.bin", report=steps.append, read=read,
                                      sleep=sleep, clock=lambda: clock[0])
        ok, message = job.run()
        self.assertTrue(ok, message)
        self.assertEqual(sent[0], file_rx.start_command("/cf/x.bin"))
        self.assertIn(file_rx.resend_command(1000, 1000), sent)
        self.assertEqual(sent[-1], file_rx.done_command(0xBEEF))
        self.assertIn("DONE sent", message)

    def test_no_file_and_an_old_file(self):
        clock = [1000.0]
        old = {"receive": {"name": "x.bin", "size": 1, "received": 1, "missing": [], "started": 10.0,
                           "state": "COMPLETE", "file_crc": 1}}
        job = file_relay.AutoDownlink(lambda p: None, "/cf/x.bin", report=lambda _: None, read=lambda: old,
                                      sleep=lambda t: clock.__setitem__(0, clock[0] + t), clock=lambda: clock[0])
        ok, message = job.run()
        self.assertFalse(ok)
        self.assertIn("no START segment seen", message)


class CommandWindowTest(WindowBase):
    def setUp(self):
        super().setUp()
        self.mod = load(CMD_PAGE)
        self.sat = FakeSat()
        self.chooser = self.mod.FileRelayCommand("127.0.0.1", 1234, sender_factory=lambda: self.sat, listen=False)
        self.content = random.Random(3).randbytes(5000)
        self.file = self.tmp / "relay.bin"
        self.file.write_bytes(self.content)

    def window(self, mode):
        page = self.chooser.open(mode)
        if mode != "DOWNLINK":
            page.box = self.sat.box
            page.edit_file.setText(str(self.file))
        return page

    def test_chooser_has_three_transfers(self):
        self.assertEqual([b.text() for b in self.chooser.buttons.values()], ["UPLINK", "DOWNLINK", "RELAY"])
        self.chooser.buttons["RELAY"].click()
        self.assertIsInstance(self.chooser.windows["RELAY"], self.mod.UplinkWindow)
        self.assertIs(self.chooser.open("RELAY"), self.chooser.windows["RELAY"])  # one window per kind
        self.assertIsInstance(self.chooser.open("DOWNLINK"), self.mod.DownlinkWindow)

    def test_only_start_buttons(self):
        for mode in ("UPLINK", "DOWNLINK", "RELAY"):
            page = self.window(mode)
            self.assertEqual(page.btn_start.text(), "START")
            for gone in ("btn_output_enable", "btn_data", "btn_end", "btn_status", "btn_cancel", "btn_add_dest",
                         "btn_done", "btn_remove_dest", "btn_resend", "btn_refresh"):
                self.assertNotIn(gone, vars(page), f"{mode}: {gone}")
        source = CMD_PAGE.read_text()
        for name in ("OUTPUT_ENABLE\")", "\"DATA\")", "\"END\")", "\"STATUS\")", "\"CANCEL\")", "\"ADD_DEST\")",
                     "\"DONE\")", "\"REMOVE_DEST\")", "\"RESEND\")", "DL_START"):
            self.assertNotIn(f"QPushButton({name}" if not name.startswith("DL") else name, source)

    def test_uplink_window(self):
        page = self.window("UPLINK")
        page.edit_my_ip.setText("10.0.0.7")
        page.btn_start.click()
        self.assertIn("/cf/inbox/relay.bin uploaded and checked on board", page.lbl_status.text())
        self.assertEqual((page.bar.maximum(), page.bar.value()), (5000, 5000))
        self.assertEqual(page.btn_start.text(), "START")
        self.assertEqual(self.sat.packets[0], file_relay.output_enable_command("10.0.0.7"))  # TM here first
        self.assertEqual(self.sat.sent(0x18C3), [])
        self.assertEqual(self.sat.sent(0x18C2)[0], file_relay.upload_start_command("relay.bin", 5000,
                                                                                   zlib.crc32(self.content)))

    def test_relay_window(self):
        page = self.window("RELAY")
        page.spin_tag.setValue(3)
        page.btn_start.click()
        self.assertIn("/cf/relay/relay.bin uploaded and checked on board", page.lbl_status.text())
        self.assertEqual(self.sat.packets[1], file_relay.relay_start_command("relay.bin", 5000,
                                                                             zlib.crc32(self.content), 3))
        self.assertEqual(page.bar.value(), 5000)
        source = CMD_PAGE.read_text()
        self.assertIn('rows.append(("DestTag", self.spin_tag))', source)  # RELAY only
        self.assertIn('rows.append(("Progress", self.bar))', source)

    def test_bad_file_name_is_refused_before_sending(self):
        page = self.window("UPLINK")
        bad = self.tmp / "a_name_too_long.bin"
        bad.write_bytes(b"x")
        page.edit_file.setText(str(bad))
        page.btn_start.click()
        self.assertEqual(self.sat.packets, [])
        self.assertIn("must be 1 to 14 bytes", page.lbl_status.text())

    def test_downlink_start_follows_the_file_to_done(self):
        import time as _time
        page = self.window("DOWNLINK")
        file_relay.write_state({"time": 0, "transmit": None, "receive": {
            "name": "msn_param.txt", "size": 10, "received": 10, "missing": [], "end_crc": 0x55,
            "file_crc": 0x55, "state": "COMPLETE", "verified": True, "path": "/x", "dest_tag": 0,
            "started": _time.time() + 5}})  # as the telemetry window writes it once the file is in
        page.edit_dl_file.setText("  /cf/msn_param.txt ")
        page.btn_start.click()
        self.assertEqual(self.sat.packets, [file_rx.start_command("/cf/msn_param.txt"), file_rx.done_command(0x55)])
        self.assertIn("DONE sent", page.lbl_status.text())
        self.assertEqual((page.lbl_missing.text(), page.lbl_crc.text()), ("Missing: none", "CRC-32: 00000055"))
        page.edit_dl_file.setText("msn_param.txt")  # not a full path: refused before sending
        page.btn_start.click()
        self.assertIn("full path", page.lbl_status.text())
        self.assertEqual(len(self.sat.packets), 2)

    def test_command_system_opens_the_window(self):
        # A DATA row right under MESL APP in the page table, not a button above it
        source = (REPO / "Subsystems" / "cmdGui" / "CommandSystem.py").read_text()
        self.assertNotIn("btn_file_relay", source)
        self.assertNotIn('"File"', source)
        self.assertIn("f'python3 {ROOTDIR}/{cmdClass[idx]} '", source)  # each row its own window
        with open(REPO / "Subsystems" / "cmdGui" / "command-pages.txt") as f:
            rows = [[c.strip() for c in r] for r in csv.reader(f, skipinitialspace=True)
                    if r and not r[0].startswith("#")]
        names = [r[0] for r in rows]
        self.assertEqual(names[names.index("MESL APP") + 1], "DATA")
        (row,) = [r for r in rows if r[0] == "DATA"]
        self.assertEqual(row[4], "FileRelayCommand.py")
        # the options the Command System passes to every row
        args = self.mod.parse_args(['--title="DATA"', "--pktid=0x18c3", "--file=null",
                                    "--address=10.0.0.5", "--port=1234", "--endian=BE"])
        self.assertEqual((args.host, args.port, args.mode), ("10.0.0.5", 1234, None))
        self.assertEqual(self.mod.parse_args(["--mode=relay"]).mode, "relay")
        for word in ("Station A", "Station B", "(A)", "(B)", "Ground A", "Ground B"):
            self.assertNotIn(word, CMD_PAGE.read_text() + TLM_PAGE.read_text())


class TelemetryWindowTest(WindowBase):
    def setUp(self):
        super().setUp()
        self.mod = load(TLM_PAGE)
        self.out = self.tmp / "received"
        self.page = self.mod.FileRelayTelemetry((), out_dir=self.out, dest_tag=2)
        self.addCleanup(self.page.receiver.close)
        self.content = random.Random(5).randbytes(20_000)

    def test_only_the_receive_part_is_shown(self):
        source = TLM_PAGE.read_text()
        self.assertIn('QGroupBox(f"Receive', source)
        self.assertNotIn("Transmit", source.split('"""', 2)[2])  # no Transmit box
        self.assertNotIn("QPlainTextEdit", source)  # Missing: a line, no box

    def test_relay_status_still_goes_to_the_state_file(self):
        self.page.handle_packet(status_packet(state=3, name="/cf/relay/up.bin", size=9600, received=9600,
                                              expected=0xABCD, file_crc=0xABCD))
        self.assertEqual(json.loads(self.state.read_text())["transmit"]["state"], "COMPLETE")

    def test_receive_saves_the_file(self):
        for packet in file_segments("down.bin", self.content):
            self.page.handle_packet(packet)
        self.assertEqual((self.out / "down.bin").read_bytes(), self.content)
        self.assertEqual(self.page.rx_state.text(), "COMPLETE")
        self.assertEqual(self.page.rx_saved.text(), str(self.out / "down.bin"))
        self.assertIn("START 1, DATA 20, END 1", self.page.rx_segments.text())
        rx = json.loads(self.state.read_text())["receive"]
        self.assertEqual((rx["state"], rx["file_crc"], rx["missing"]), ("COMPLETE", zlib.crc32(self.content), []))

    def test_receive_shows_missing_ranges_and_other_tags_are_ignored(self):
        segs = file_segments("gap.bin", self.content)
        for packet in segs[:5] + segs[8:]:  # 3 DATA segments lost
            self.page.handle_packet(packet)
        self.assertEqual(self.page.rx_state.text(), "RECEIVING")
        self.assertEqual(self.page.rx_gaps.text(), "1 range(s)")
        self.assertEqual(json.loads(self.state.read_text())["receive"]["missing"], [[4096, 3072]])
        self.page.spin_tag.setValue(3)  # now only DestTag 3
        self.page.handle_packet(file_segments("x.bin", b"abc", dest_tag=2)[0])
        self.assertEqual(self.page.receiver.name, "gap.bin")

    def test_receive_saves_a_downlink_file_with_dest_tag_0(self):
        down = file_segments("asked.bin", self.content, dest_tag=0, mid=file_rx.FILE_DL_SEG_TLM_MID)
        for packet in down:  # DestTag 2 set: the 0x08C0 file (tag 0) is still ours
            self.page.handle_packet(packet)
        self.assertEqual((self.out / "asked.bin").read_bytes(), self.content)
        self.assertEqual(self.page.rx_state.text(), "COMPLETE")
        self.assertEqual(self.page.rx_file.text(), "asked.bin (20000 B, downlink 0x8c0)")
        rx = json.loads(self.state.read_text())["receive"]
        self.assertEqual((rx["verified"], rx["file_crc"]), (True, zlib.crc32(self.content)))
        # a relay file goes by its DestTag
        for packet in file_segments("other.bin", b"o" * 3000, dest_tag=5):
            self.page.handle_packet(packet)
        self.assertFalse((self.out / "other.bin").exists())
        for packet in file_segments("relayed.bin", b"r" * 3000, dest_tag=2):
            self.page.handle_packet(packet)
        self.assertEqual(self.page.rx_file.text(), "relayed.bin (3000 B, relay 0x8c3)")
        self.assertEqual((self.out / "relayed.bin").read_bytes(), b"r" * 3000)

    def test_add_and_remove_dest_for_this_station(self):
        import gs_instance  # noqa: PLC0415

        sat = FakeSat()
        old = os.environ.get(gs_instance.ENV)
        os.environ[gs_instance.ENV] = "1245"
        try:
            page = self.mod.FileRelayTelemetry((), out_dir=self.out, dest_tag=2, sender=sat)
        finally:
            os.environ.pop(gs_instance.ENV) if old is None else os.environ.__setitem__(gs_instance.ENV, old)
        self.addCleanup(page.receiver.close)
        page.edit_new_dest.setText("10.0.0.9")
        page.btn_add_dest.click()
        page.btn_remove_dest.click()
        self.assertEqual(sat.packets, [file_rx.add_dest_command("10.0.0.9", 1245),
                                       file_rx.remove_dest_command("10.0.0.9", 1245)])
        self.assertIn("REMOVE_DEST 10.0.0.9:1245 sent", page.lbl_dest.text())
        # the main station (TM 1235): sent, with a warning about frames coming twice
        main = self.mod.FileRelayTelemetry((), out_dir=self.out, dest_tag=2, sender=FakeSat())
        self.addCleanup(main.receiver.close)
        main.btn_add_dest.click()
        self.assertIn("every frame now comes twice", main.lbl_dest.text())
        page.edit_new_dest.setText("1234567890.1234567")  # too long: not sent
        page.btn_add_dest.click()
        self.assertEqual(len(sat.packets), 2)

    def test_sat_starts_as_the_detected_ip_and_follows_it_until_edited(self):
        import gs_instance  # noqa: PLC0415

        self.assertEqual(self.page.edit_sat.text(), "127.0.0.1")  # nothing detected yet
        self.assertTrue(self.page.sat_timer.isActive())
        gs_instance.record_spacecraft({"Spacecraft1": "192.168.7.2"})
        self.page.follow_detected_sat()
        self.assertEqual(self.page.edit_sat.text(), "192.168.7.2")
        opened = self.mod.FileRelayTelemetry((), out_dir=self.out, dest_tag=2)  # opened after detection
        self.addCleanup(opened.receiver.close)
        self.assertEqual(opened.edit_sat.text(), "192.168.7.2")
        self.page.edit_sat.setText("10.0.0.5")  # typed in by hand: kept
        self.page.edit_sat.setModified(True)
        gs_instance.record_spacecraft({"Spacecraft1": "192.168.7.3"})
        self.page.follow_detected_sat()
        self.assertEqual(self.page.edit_sat.text(), "10.0.0.5")
        self.assertFalse(self.page.sat_timer.isActive())
        given = self.mod.FileRelayTelemetry((), out_dir=self.out, dest_tag=2, sat=("10.1.1.1", 1234))  # --sat
        self.addCleanup(given.receiver.close)
        self.assertEqual(given.edit_sat.text(), "10.1.1.1")
        self.assertFalse(given.sat_timer.isActive())

    def test_add_dest_goes_to_the_sat_address(self):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(rx.close)
        rx.bind(("127.0.0.1", 0))
        rx.settimeout(2)
        page = self.mod.FileRelayTelemetry((), out_dir=self.out, dest_tag=2, sat=(None, rx.getsockname()[1]))
        self.addCleanup(page.receiver.close)
        self.addCleanup(lambda: page.sender and page.sender.close())
        page.edit_sat.setText("127.0.0.1")
        page.edit_new_dest.setText("10.0.0.9")
        page.btn_add_dest.click()
        frame, _ = rx.recvfrom(4096)
        self.assertEqual(sat_tc_extract_packet(frame), file_rx.add_dest_command("10.0.0.9", 1235))
        self.assertIn(f"sent to 127.0.0.1:{rx.getsockname()[1]}", page.lbl_dest.text())
        page.edit_sat.setText("sat.example")  # not an IP: nothing sent
        page.btn_remove_dest.click()
        self.assertIn("SAT 'sat.example' is not an IPv4 address", page.lbl_dest.text())
        rx.settimeout(0.3)
        with self.assertRaises(socket.timeout):
            rx.recvfrom(4096)

    def test_subscriptions_from_the_telemetry_system(self):
        sub = self.mod.subscriptions
        self.assertEqual(sub("GroundSystem.0x8c2"),
                         ["GroundSystem.Spacecraft1.TelemetryPackets.0x8c2",
                          "GroundSystem.Spacecraft1.TelemetryPackets.0x8c0",
                          "GroundSystem.Spacecraft1.TelemetryPackets.0x8c3"])
        self.assertEqual(sub("GroundSystem.Spacecraft2.TelemetryPackets.0x8c2")[2],
                         "GroundSystem.Spacecraft2.TelemetryPackets.0x8c3")

    def test_listed_in_the_telemetry_pages(self):
        rows = (REPO / "Subsystems" / "tlmGUI" / "telemetry-pages.txt").read_text()
        self.assertIn("DATA,                      FileRelayTelemetry.py,   0x8C2,   null", rows)
        self.assertNotIn("File", rows.split("FileRelayTelemetry.py")[0].splitlines()[-1])


class TogetherTest(WindowBase):
    """Both windows on one machine: the telemetry window's state shows in DOWNLINK."""

    def test_received_file_shows_in_downlink(self):
        tlm = load(TLM_PAGE).FileRelayTelemetry((), out_dir=self.tmp / "in", dest_tag=2)
        self.addCleanup(tlm.receiver.close)
        content = random.Random(9).randbytes(7000)
        for packet in file_segments("both.bin", content):
            tlm.handle_packet(packet)
        cmd = load(CMD_PAGE).FileRelayCommand("127.0.0.1", 1234, sender_factory=FakeSat, listen=False)
        page = cmd.open("DOWNLINK")
        self.assertEqual(page.lbl_received.text(), "Received: both.bin 7000/7000 B, COMPLETE")
        self.assertEqual(page.lbl_crc.text(), f"CRC-32: {zlib.crc32(content):08x}")
        sdlp_link.reset_tm_streams()


if __name__ == "__main__":
    unittest.main()
