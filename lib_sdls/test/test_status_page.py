"""STATUS (Telemetry System): the APP_STATUS answers (0x08D3) counted per cFS app
(Subsystems/tlmGUI/StatusTelemetry.py, lib_sdls/app_status.py), and the SET_RATE button of
the MESL APP SET_RATE window. Both run on the real PyQt5 without a display (Qt offscreen
platform): the PyQt5 stand-ins of the other tests do not pass clicked(bool checked), which is
what made SET_RATE send rate 0."""

import csv
import os
import runpy
import struct
import sys
import types
import unittest

from test_groundsystem import REPO, _pyqt5_available

sys.path.insert(0, str(REPO / "lib_sdls"))
import app_status  # noqa: E402
import sch_lab  # noqa: E402

TLM_DIR = REPO / "Subsystems" / "tlmGUI"
CMD_DIR = REPO / "Subsystems" / "cmdGui"


def status_packet(name, running=1, startup=1, priority=50, stack=16384, executions=7, children=0, seq=1):
    payload = (name.encode().ljust(20, b"\0") + bytes([running, startup, 0, 0])
               + struct.pack("<IIII", priority, stack, executions, children))
    header = bytearray(16)
    header[0:2] = app_status.APP_STATUS_TLM_MID.to_bytes(2, "big")
    header[2:4] = (0xC000 | seq).to_bytes(2, "big")
    header[4:6] = (16 + len(payload) - 7).to_bytes(2, "big")
    return bytes(header) + payload


def rows(path):
    with open(path) as f:
        return [[c.strip() for c in r] for r in csv.reader(f, skipinitialspace=True) if r and not r[0].startswith("#")]


class AppStatusTest(unittest.TestCase):
    def test_parse(self):
        s = app_status.parse(status_packet("FILE_DL", running=0, startup=2, priority=0, stack=0, executions=0,
                                           seq=9), now=5.0)
        self.assertEqual((s["AppName"], s["Running"], s["Startup"], s["seq"], s["time"]),
                         ("FILE_DL", "NO", "DISABLED", 9, 5.0))
        self.assertIsNone(app_status.parse(status_packet("X")[:40]))
        self.assertIsNone(app_status.parse(b"\x08\xd0" + status_packet("X")[2:]))

    def test_log_keeps_each_app_apart(self):
        log = app_status.StatusLog()
        for name in ("MSN_APP", "TO_LAB_APP", "MSN_APP", "NO_SUCH_APP"):
            log.add(app_status.parse(status_packet(name)))
        self.assertEqual((log.count("MSN_APP"), log.count("TO_LAB_APP"), log.count("CI_LAB_APP"), log.total()),
                         (2, 1, 0, 4))
        self.assertIn("NO_SUCH_APP", log.records)

    def test_mesl_is_a_display_name_only(self):
        self.assertEqual(app_status.display_name("MSN_APP"), "MESL_APP")
        self.assertEqual(app_status.display_name("FILE_DL"), "FILE_DL")
        self.assertIn("MSN_APP", app_status.APPS)  # the name the satellite puts in the packet


class StatusListedTest(unittest.TestCase):
    def test_status_row_instead_of_the_app_status_page(self):
        pages = rows(TLM_DIR / "telemetry-pages.txt")
        names = [r[0] for r in pages]
        self.assertEqual(names[names.index("DATA") + 1:names.index("STATUS") + 1],
                         ["MESL HK Tlm", "MESL HK Rate", "MESL TEMP Tlm", "MESL DIAG Tlm", "STATUS"])
        (row,) = [r for r in pages if r[0] == "STATUS"]
        self.assertEqual(row[1:], ["StatusTelemetry.py", "0x8D3", "null"])
        self.assertFalse([n for n in names if "MSN" in n or n == "File"])


@unittest.skipUnless(_pyqt5_available(), "PyQt5 not installed")
class RealQtTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PyQt5.QtWidgets import QApplication  # noqa: PLC0415

        cls.app = QApplication.instance() or QApplication([])


class StatusWindowTest(RealQtTest):
    def setUp(self):
        mod = types.SimpleNamespace(**runpy.run_path(str(TLM_DIR / "StatusTelemetry.py"), run_name="status_page"))
        self.page = mod.StatusTelemetry(listen=False)
        self.addCleanup(self.page.deleteLater)

    def test_one_button_per_app(self):
        self.assertEqual([b.text() for b in self.page.buttons.values()],
                         ["CI_LAB_APP", "TO_LAB_APP", "SCH_LAB_APP", "MESL_APP", "SAMPLE_APP", "BLINKY_APP",
                          "FILE_DL"])
        self.assertEqual(self.page.windowTitle().split(" [")[0], "STATUS")

    def test_counts_per_app_name(self):
        page = self.page
        for name in ("MSN_APP", "MSN_APP", "TO_LAB_APP"):
            page.handle_packet(status_packet(name))
        page.handle_packet(status_packet("SAMPLE_APP", startup=2))
        self.assertEqual(page.cells["MSN_APP"]["count"].text(), "2")
        self.assertEqual(page.cells["TO_LAB_APP"]["count"].text(), "1")
        self.assertEqual(page.cells["CI_LAB_APP"]["count"].text(), "0")
        self.assertEqual(page.cells["SAMPLE_APP"]["startup"].text(), "DISABLED")
        self.assertEqual(page.lbl_total.text(), "APP_STATUS packets: 4")
        self.assertIsNone(page.handle_packet(b"\x08\xd0" + bytes(60)))  # not APP_STATUS

    def test_unknown_app_gets_its_own_row(self):
        page = self.page
        page.handle_packet(status_packet("NO_SUCH_APP", running=0, startup=0))
        self.assertEqual(page.buttons["NO_SUCH_APP"].text(), "NO_SUCH_APP")
        self.assertEqual(page.cells["NO_SUCH_APP"]["running"].text(), "NO")

    def test_app_button_opens_the_detail(self):
        page = self.page
        page.handle_packet(status_packet("MSN_APP", priority=95, executions=21, seq=3))
        page.buttons["MSN_APP"].click()
        detail = page.details["MSN_APP"]
        self.assertTrue(detail.isVisible())
        self.assertEqual(detail.windowTitle().split(" [")[0], "STATUS: MESL_APP")
        self.assertEqual((detail.lbl_count.text(), detail.values["Priority"].text(),
                          detail.values["ExecutionCounter"].text()), ("1", "95", "21"))
        self.assertTrue(detail.raw.toPlainText().startswith("08 d3 c0 03"))
        page.handle_packet(status_packet("MSN_APP", executions=25, seq=4))  # open detail follows
        self.assertEqual(detail.history.rowCount(), 2)
        self.assertEqual(detail.history.item(0, 1).text(), "4")  # newest first
        self.assertEqual(detail.values["ExecutionCounter"].text(), "25")
        page.buttons["MSN_APP"].click()
        self.assertEqual(len(page.details), 1)  # the same window again


class SetRateButtonTest(RealQtTest):
    def test_set_rate_button_sends_the_rate_typed(self):
        mod = types.SimpleNamespace(**runpy.run_path(str(CMD_DIR / "ScheduleCommand.py"), run_name="sch_page"))
        sent = []
        page = mod.ScheduleCommand("127.0.0.1", 1234, sender=types.SimpleNamespace(send=sent.append,
                                                                                   close=lambda: None))
        self.addCleanup(page.deleteLater)
        page.combo_app.setCurrentIndex(2)  # MESL APP
        page.spin_rate.setValue(2)
        page.btn_set_rate.click()
        page.btn_default.click()
        self.assertEqual(sent, [sch_lab.set_rate_command(0x18D1, 0x08D0, 2),
                                sch_lab.set_rate_command(0x18D1, 0x08D0, 4)])


if __name__ == "__main__":
    unittest.main()
