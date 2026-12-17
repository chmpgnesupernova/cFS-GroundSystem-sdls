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
import tempfile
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
        self.assertEqual([app_status.display_name(n) for n in ("MSN_APP", "FILE_DL", "CFE_SB", "TO_LAB_APP")],
                         ["MESL_APP", "DATA", "SB", "TO_LAB_APP"])
        self.assertIn("MSN_APP", app_status.APPS)  # the name the satellite puts in the packet
        self.assertTrue({"SAMPLE_APP", "BLINKY_APP"} <= set(app_status.APPS))  # all of the startup script


class StatusListedTest(unittest.TestCase):
    def test_status_row_instead_of_the_app_status_page(self):
        pages = rows(TLM_DIR / "telemetry-pages.txt")
        names = [r[0] for r in pages]
        self.assertEqual(names[names.index("DATA"):names.index("DATA") + 6],
                         ["DATA", "STATUS", "HK Rate", "MESL HK Tlm", "MESL TEMP Tlm", "MESL DIAG Tlm"])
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

    def column(self, col):
        tbl = self.page.tbl_tlm_sys
        return [tbl.item(row, col).text() for row in range(tbl.rowCount())]

    def test_table_like_the_telemetry_system(self):
        tbl = self.page.tbl_tlm_sys
        self.assertEqual([tbl.horizontalHeaderItem(c).text() for c in range(4)],
                         ["App", "Running", "Startup", "Packet Count"])
        self.assertEqual(self.column(0), ["ES", "EVS", "SB", "TBL", "TIME", "SAMPLE_APP", "CI_LAB_APP", "TO_LAB_APP",
                                          "SCH_LAB_APP", "BLINKY_APP", "DATA", "MESL_APP"])
        # cFE core: running, not in the startup script; the others unknown until their APP_STATUS
        self.assertEqual(self.column(1), ["YES"] * 5 + ["-"] * 7)
        self.assertEqual(self.column(2), ["cFE core"] * 5 + ["-"] * 7)
        self.assertEqual(tbl.cellWidget(0, 4).text(), "Display Page")
        self.assertEqual(self.page.windowTitle().split(" [")[0], "STATUS")

    def test_running_and_count_per_app_name(self):
        page = self.page
        for name in ("MSN_APP", "MSN_APP", "CFE_ES"):
            page.handle_packet(status_packet(name))
        page.handle_packet(status_packet("FILE_DL", running=0, startup=2))
        self.assertEqual([page.cell("MSN_APP", c) for c in (1, 2, 3)], ["YES", "ENABLED", "2"])
        self.assertEqual([page.cell("CFE_ES", c) for c in (1, 2, 3)], ["YES", "cFE core", "1"])
        self.assertEqual([page.cell("FILE_DL", c) for c in (1, 2, 3)], ["NO", "DISABLED", "1"])
        self.assertEqual([page.cell("CI_LAB_APP", c) for c in (1, 2, 3)], ["-", "-", "0"])
        page.handle_packet(status_packet("MSN_APP", startup=2))  # SET_STARTUP disable, asked again
        self.assertEqual(page.cell("MSN_APP", 2), "DISABLED")
        self.assertEqual(page.packet_count.value(), 5)
        self.assertIsNone(page.handle_packet(b"\x08\xd0" + bytes(60)))  # not APP_STATUS

    def test_unknown_app_gets_its_own_row(self):
        self.page.handle_packet(status_packet("NO_SUCH_APP", running=0, startup=0))
        self.assertEqual(self.column(0)[-1], "NO_SUCH_APP")
        self.assertEqual(self.page.cell("NO_SUCH_APP", 1), "NO")

    def test_app_page_like_a_generic_telemetry_page(self):
        page = self.page
        page.handle_packet(status_packet("MSN_APP", priority=95, executions=21, seq=3))
        page.tbl_tlm_sys.cellWidget(page.rows.index("MSN_APP"), 4).click()
        detail = page.details["MSN_APP"]
        self.assertTrue(detail.isVisible())
        tbl = detail.tbl_telemetry
        self.assertEqual([tbl.horizontalHeaderItem(c).text() for c in range(2)],
                         ["Telemetry Point Label", "Telemetry Point Value"])
        self.assertEqual(detail.sub_system_line_edit.text(), "MESL_APP")
        self.assertEqual(detail.sequence_count.value(), 3)
        self.assertEqual((detail.value("App Name"), detail.value("Running"), detail.value("Priority"),
                          detail.value("Execution Counter"), detail.value("Packets Received")),
                         ("MSN_APP", "YES", "95", "21", "1"))
        page.handle_packet(status_packet("MSN_APP", executions=25, seq=4))  # the open page follows
        self.assertEqual((detail.value("Execution Counter"), detail.value("Packets Received")), ("25", "2"))
        page.tbl_tlm_sys.cellClicked.emit(page.rows.index("MSN_APP"), 0)  # a click on the row: same page
        self.assertEqual(len(page.details), 1)

    def test_app_page_before_any_packet(self):
        detail = self.page.open_detail("CFE_EVS")  # core: running normally without asking
        self.assertEqual(detail.sub_system_line_edit.text(), "EVS")
        self.assertEqual((detail.value("Running"), detail.value("Startup"), detail.value("Packets Received")),
                         ("YES", "cFE core", "0"))
        self.assertIn("running normally", detail.value("State"))
        self.page.handle_packet(status_packet("CFE_EVS", startup=0, executions=7))  # asked with CFE_EVS
        self.assertEqual((detail.value("Packets Received"), detail.value("Execution Counter")), ("1", "7"))
        self.assertIn("running normally", detail.value("State"))
        other = self.page.open_detail("SCH_LAB_APP")
        self.assertEqual(other.value("Running"), "-")
        self.assertIn("no APP_STATUS yet", other.value("State"))


class SetRateButtonTest(RealQtTest):
    def test_set_rate_button_sends_the_rate_typed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        old = os.environ.get("GS_SCH_RATES")
        os.environ["GS_SCH_RATES"] = os.path.join(tmp.name, "rates.json")
        self.addCleanup(lambda: os.environ.__setitem__("GS_SCH_RATES", old) if old is not None
                        else os.environ.pop("GS_SCH_RATES", None))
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
