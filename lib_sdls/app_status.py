"""APP_STATUS telemetry (MID 0x08D3), the answer to MESL_APP GET_APP_STATUS (FC 5).

Layout from cFS apps/mission_app (msn_app_msg.h, README section 4), payload little endian:

    0-15   cFS telemetry header
    16-35  AppName[20]      the cFE name asked for, NUL padded
    36     Running          0 NO, 1 YES (ES knows the app)
    37     Startup          0 not in the script, 1 enabled, 2 disabled
    38-39  spare
    40-43  Priority
    44-47  StackSize
    48-51  ExecutionCounter
    52-55  ChildTasks

The satellite app is MSN_APP; the ground shows it as MESL_APP (display only: the name in
the packet and the name typed into GET_APP_STATUS stay MSN_APP).
"""

import struct
import time

APP_STATUS_TLM_MID = 0x08D3
PACKET_SIZE = 56

# cFS apps the STATUS window lists from the start (cFE names, as in the startup script).
APPS = ("CI_LAB_APP", "TO_LAB_APP", "SCH_LAB_APP", "MSN_APP", "SAMPLE_APP", "BLINKY_APP", "FILE_DL")
DISPLAY_NAMES = {"MSN_APP": "MESL_APP"}

RUNNING = ("NO", "YES")
STARTUP = ("NOT IN SCRIPT", "ENABLED", "DISABLED")
FIELDS = ("Running", "Startup", "Priority", "StackSize", "ExecutionCounter", "ChildTasks")


def display_name(app_name):
    return DISPLAY_NAMES.get(app_name, app_name)


def _enum(names, value):
    return names[value] if value < len(names) else str(value)


def parse(packet, now=None):
    """dict of the APP_STATUS fields, or None for another MID or a short packet."""
    if len(packet) < PACKET_SIZE or struct.unpack_from(">H", packet)[0] != APP_STATUS_TLM_MID:
        return None
    priority, stack, executions, children = struct.unpack_from("<IIII", packet, 40)
    return {
        "time": time.time() if now is None else now,
        "seq": struct.unpack_from(">H", packet, 2)[0] & 0x3FFF,
        "AppName": packet[16:36].split(b"\0", 1)[0].decode("ascii", "replace"),
        "Running": _enum(RUNNING, packet[36]),
        "Startup": _enum(STARTUP, packet[37]),
        "Priority": priority,
        "StackSize": stack,
        "ExecutionCounter": executions,
        "ChildTasks": children,
        "raw": bytes(packet[:PACKET_SIZE]),
    }


class StatusLog:
    """Received APP_STATUS packets, per AppName, in arrival order."""

    def __init__(self, apps=APPS):
        self.records = {name: [] for name in apps}

    def add(self, status):
        self.records.setdefault(status["AppName"], []).append(status)
        return status["AppName"]

    def count(self, app_name):
        return len(self.records.get(app_name, ()))

    def total(self):
        return sum(len(r) for r in self.records.values())

    def latest(self, app_name):
        records = self.records.get(app_name)
        return records[-1] if records else None
