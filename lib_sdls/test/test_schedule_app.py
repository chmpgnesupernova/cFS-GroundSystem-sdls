"""MESL APP SET_RATE: the SCH_LAB SET_RATE command window (Subsystems/cmdGui/ScheduleCommand.py,
opened from the MESL APP command page), the MESL HK Rate telemetry page whose rate it changes (Subsystems/tlmGUI/ScheduleTelemetry.py), and
lib_sdls/sch_lab.py behind both. Layouts from Heeseung1123/sch_lab 4345ca8 (README, sch_lab_app.c)
and the CI_LAB / TO_LAB / MSN_APP HK structures."""

import csv
import pickle
import struct
import sys
import types
import unittest

from test_file_relay import load
from test_groundsystem import REPO

sys.path.insert(0, str(REPO / "lib_sdls"))
import file_rx  # noqa: E402
import sch_lab  # noqa: E402

CMD_DIR = REPO / "Subsystems" / "cmdGui"
TLM_DIR = REPO / "Subsystems" / "tlmGUI"


def rows(path):
    with open(path) as f:
        return [[c.strip() for c in r] for r in csv.reader(f, skipinitialspace=True) if r and not r[0].startswith("#")]


def hk(mid, payload):
    header = mid.to_bytes(2, "big") + b"\xc0\x01" + (16 + len(payload) - 7).to_bytes(2, "big") + bytes(10)
    return header + payload


class SetRateCommandTest(unittest.TestCase):
    def test_packet_as_in_the_sch_lab_readme(self):
        # cmdUtil --pktid=0x1886 --cmdcode=0 --uint32=0x18D1 --uint32=0x08D0 --uint32=2
        p = sch_lab.set_rate_command(0x18D1, 0x08D0, 2)
        self.assertEqual(len(p), 20)
        self.assertEqual(p[:7], bytes.fromhex("1886c000000d00"))  # length 13 = 20 - 7, FC 0
        self.assertEqual(p[8:], struct.pack("<III", 0x18D1, 0x08D0, 2))
        x = 0
        for b in p:
            x ^= b
        self.assertEqual(x, 0xFF)

    def test_refused_like_on_board(self):
        for args in ((0x18D1, 0x08D0, 3601), (0x18D1, 0x18D0, 4), (0, 0x08D0, 4)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                sch_lab.set_rate_command(*args)
        sch_lab.set_rate_command(0x18D1, 0, 0)  # stop: the TLM MID is not used

    def test_apps_of_the_schedule_table(self):
        self.assertEqual([(a.name, a.request_mid, a.tlm_mid, a.default_rate) for a in sch_lab.APPS],
                         [("CI_LAB", 0x1885, 0x0884, 8), ("TO_LAB", 0x1881, 0x0880, 8),
                          ("MESL APP", 0x18D1, 0x08D0, 4)])

    def test_hk_decoding(self):
        ci = hk(0x0884, bytes([1, 7, 0, 1]) + bytes(8) + struct.pack("<III", 120, 2, 0))
        self.assertEqual(sch_lab.decode_hk(ci)[1], {"Commands": 7, "Command errors": 1, "Ingest packets": 120,
                                                    "Ingest errors": 2})
        to = hk(0x0880, bytes([5, 0, 0, 0]))
        self.assertEqual(sch_lab.decode_hk(to)[1], {"Commands": 5, "Command errors": 0})
        msn = hk(0x08D0, bytes([3, 1, 1, 0]) + struct.pack("<fiii", 75.0, 50, -20, 1))
        self.assertEqual(sch_lab.decode_hk(msn)[1], {"Commands": 3, "Command errors": 1, "Temp status": "HIGH",
                                                     "Temperature": "75.0 C", "TEMP_HIGH": 50, "TEMP_LOW": -20,
                                                     "TEMP_PERIOD": 1})
        self.assertEqual(sch_lab.decode_hk(hk(0x0800, bytes(20))), (None, {}))


class ScheduleCommandWindowTest(unittest.TestCase):
    def setUp(self):
        self.mod = load(CMD_DIR / "ScheduleCommand.py")
        self.sent = []
        sender = types.SimpleNamespace(send=lambda p: self.sent.append(p), close=lambda: None)
        self.page = self.mod.ScheduleCommand("127.0.0.1", 1234, sender=sender)

    def test_a_row_of_the_mesl_app_page(self):
        # In the MESL APP page (0x18D0) as "SET_RATE (SCH_LAB)", but sent on SCH_LAB's own MID 0x1886:
        # the row's parameter file is the window script, which UdpCommands opens with the page address.
        (row,) = [r for r in rows(CMD_DIR / "command-pages.txt") if r[0] == "MESL APP"]
        self.assertEqual(row[1:5], ["MSN_APP_CMD", "0x18D0", "LE", "UdpCommands.py"])
        self.assertFalse([r for r in rows(CMD_DIR / "command-pages.txt") if "Schedule" in r[0]])
        with open(CMD_DIR / "CommandFiles" / "MSN_APP_CMD", "rb") as f:
            labels, _, param_files = pickle.load(f)
        self.assertEqual(param_files[labels.index("SET_RATE (SCH_LAB)")], "ScheduleCommand.py")
        self.assertIn('param_files[idx].endswith(".py")', (CMD_DIR / "UdpCommands.py").read_text())
        args = self.mod.parse_args(["--address=10.0.0.5", "--port=1234"])
        self.assertEqual((args.host, args.port), ("10.0.0.5", 1234))

    def test_app_fills_the_mids_and_default_rate(self):
        page = self.page
        self.assertEqual(page.combo_app.items, ["CI_LAB", "TO_LAB", "MESL APP", "Other"])
        page.combo_app.setCurrentIndex(2)
        self.assertEqual((page.edit_request.text(), page.edit_tlm.text(), page.spin_rate.value()),
                         ("0x18D1", "0x08D0", 4))
        self.assertTrue(page.edit_request.isReadOnly())
        page.combo_app.setCurrentIndex(3)
        self.assertFalse(page.edit_request.isReadOnly())

    def test_set_rate_stop_and_default(self):
        page = self.page
        page.combo_app.setCurrentIndex(2)
        page.spin_rate.setValue(1)
        page.btn_set_rate.click()
        page.spin_rate.setValue(0)
        page.btn_set_rate.click()
        page.btn_default.click()
        self.assertEqual(self.sent, [sch_lab.set_rate_command(0x18D1, 0x08D0, 1),
                                     sch_lab.set_rate_command(0x18D1, 0x08D0, 0),
                                     sch_lab.set_rate_command(0x18D1, 0x08D0, 4)])
        self.assertEqual(page.spin_rate.value(), 4)
        self.assertIn("SET_RATE 0x18d1 -> every 4 s sent", page.lbl_status.text())

    def test_other_entry_is_checked_before_sending(self):
        page = self.page
        page.combo_app.setCurrentIndex(3)
        page.edit_request.setText("0x1883")
        page.edit_tlm.setText("0x1883")  # a command MID, not telemetry
        page.spin_rate.setValue(4)
        page.btn_set_rate.click()
        self.assertEqual(self.sent, [])
        self.assertIn("HK telemetry MID must be 0x0800-0x0FFF", page.lbl_status.text())
        page.edit_tlm.setText("0x0883")
        page.btn_set_rate.click()
        self.assertEqual(self.sent, [sch_lab.set_rate_command(0x1883, 0x0883, 4)])


class ScheduleTelemetryPageTest(unittest.TestCase):
    def setUp(self):
        self.mod = load(TLM_DIR / "ScheduleTelemetry.py")
        self.now = [1000.0]
        self.page = self.mod.ScheduleTelemetry(listen=False, clock=lambda: self.now[0])

    def test_listed_with_the_mesl_pages(self):
        names = [r[0] for r in rows(TLM_DIR / "telemetry-pages.txt")]
        self.assertEqual(names[names.index("MESL HK Tlm") + 1], "MESL HK Rate")
        (row,) = [r for r in rows(TLM_DIR / "telemetry-pages.txt") if r[0] == "MESL HK Rate"]
        self.assertEqual(row[1:], ["ScheduleTelemetry.py", "0x8D0", "null"])

    def test_interval_shows_the_rate(self):
        page = self.page
        msn = hk(0x08D0, bytes([3, 0, 0, 0]) + struct.pack("<fiii", 21.5, 50, -20, 1))
        for t in (1000.0, 1004.0, 1005.0):  # every 4 s, then SET_RATE 1
            self.now[0] = t
            page.handle_packet(msn)
        cells = page.cells[0x08D0]
        self.assertEqual(cells["count"].text(), "3")
        self.assertEqual(cells["interval"].text(), "1.0 s")
        self.assertIn("Temp status NORMAL", cells["values"].text())
        self.assertIn("Temperature 21.5 C", cells["values"].text())

    def test_stopped_hk_is_marked(self):
        page = self.page
        msn = hk(0x08D0, bytes([3, 0, 0, 0]) + struct.pack("<fiii", 21.5, 50, -20, 1))
        for t in (1000.0, 1001.0):  # every 1 s, then SET_RATE 0
            self.now[0] = t
            page.handle_packet(msn)
        self.now[0] = 1009.0  # CI_LAB HK 8 s later: MESL APP has been silent since
        page.handle_packet(hk(0x0884, bytes(24)))
        self.assertEqual(page.cells[0x08D0]["interval"].text(), "no HK for 8 s (was 1.0 s)")
        self.now[0] = 1010.0  # it comes again
        page.handle_packet(msn)
        self.assertEqual(page.cells[0x08D0]["interval"].text(), "9.0 s")

    def test_recent_hk_newest_first_and_other_mids_ignored(self):
        page = self.page
        page.handle_packet(hk(0x0880, bytes([1, 0, 0, 0])))
        page.handle_packet(hk(0x0884, bytes([0, 2, 0, 1]) + bytes(8) + struct.pack("<III", 9, 0, 0)))
        page.handle_packet(hk(0x0800, bytes(40)))
        lines = page.log.text().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("CI_LAB      0x0884  Commands 2", lines[0])
        self.assertIn("TO_LAB      0x0880  Commands 1", lines[1])

    def test_subscribes_to_the_three_hk_mids(self):
        self.assertEqual([self.mod.topic(a.tlm_mid) for a in sch_lab.APPS],
                         ["GroundSystem.Spacecraft1.TelemetryPackets.0x884",
                          "GroundSystem.Spacecraft1.TelemetryPackets.0x880",
                          "GroundSystem.Spacecraft1.TelemetryPackets.0x8d0"])


if __name__ == "__main__":
    unittest.main()
