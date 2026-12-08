"""STATUS selector (Subsystems/tlmGUI/StatusTelemetry.py): listed right under Event Messages in
the Telemetry System, one button per app with a status packet, each button opening that app's
status window the way the Telemetry System opens a page."""

import csv
import unittest

from test_file_relay import load
from test_groundsystem import REPO

TLM_DIR = REPO / "Subsystems" / "tlmGUI"
PAGE = TLM_DIR / "StatusTelemetry.py"


def pages():
    with open(TLM_DIR / "telemetry-pages.txt") as f:
        return [[c.strip() for c in r] for r in csv.reader(f, skipinitialspace=True)
                if r and not r[0].startswith("#")]


class StatusPageTest(unittest.TestCase):
    def setUp(self):
        self.mod = load(PAGE)
        self.launched = []
        self.page = self.mod.StatusTelemetry("L", "GroundSystem.0x8d3", listen=False, launch=self.launched.append)

    def test_right_under_event_messages(self):
        names = [r[0] for r in pages()]
        self.assertEqual(names[:3], ["Event Messages", "STATUS", "Data"])
        self.assertEqual(pages()[1][1:], ["StatusTelemetry.py", "0x8D3", "null"])

    def test_only_mission_app(self):
        # SCH_LAB sends no telemetry of its own, so only MISSION APP has a status packet
        self.assertEqual(list(self.page.buttons), ["MISSION APP"])
        self.assertEqual(self.mod.STATUS_APPS, [("MISSION APP", 0x08D3, "GenericTelemetry.py",
                                                 "msn-app-status-tlm.txt")])
        self.assertTrue((TLM_DIR / "msn-app-status-tlm.txt").is_file())

    def test_button_opens_the_status_window_like_the_telemetry_system(self):
        self.page.buttons["MISSION APP"].click()
        (args,) = self.launched
        self.assertEqual(args, ["python3", str(TLM_DIR / "GenericTelemetry.py"), "--title=MISSION APP STATUS",
                                "--appid=0x8d3", f"--port={0x8d3 + 10000}", "--file=msn-app-status-tlm.txt",
                                "--endian=L", "--sub=GroundSystem.0x8d3"])

    def test_generic_telemetry_takes_these_options(self):
        source = (TLM_DIR / "GenericTelemetry.py").read_text()
        for option in ("title=", "port=", "appid=", "file=", "endian=", "sub="):
            self.assertIn(f'"{option}"', source.replace("'", '"'))

    def test_counts_status_packets(self):
        self.page.count(0x08D3)
        self.page.count(0x08D3)
        self.page.count(0x08D0)  # not a status packet
        self.assertEqual(self.page.labels[0x08D3].text(), "2")

    def test_counter_subscribes_where_generic_telemetry_does(self):
        self.assertEqual(self.mod.topic(0x08D3), "GroundSystem.Spacecraft1.TelemetryPackets.0x8d3")
        self.assertIn('f"GroundSystem.Spacecraft1.TelemetryPackets.{my_tlm_pg_apid[1]}"',
                      (TLM_DIR / "GenericTelemetry.py").read_text())


if __name__ == "__main__":
    unittest.main()
