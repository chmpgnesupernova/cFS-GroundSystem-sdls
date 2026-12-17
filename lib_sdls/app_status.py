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

Names are shown as DISPLAY_NAMES gives them (MSN_APP as MESL_APP, FILE_DL as DATA, CFE_ES as
ES, ...); the name in the packet and the one typed into GET_APP_STATUS stay the cFE name.
"""

import struct
import time

APP_STATUS_TLM_MID = 0x08D3
PACKET_SIZE = 56

# cFS apps the STATUS window lists from the start, by cFE name (the name GET_APP_STATUS takes
# and the packet carries). The cFE core services are not in the startup script: they always run,
# and nothing on the ground changes them.
CORE_APPS = ("CFE_ES", "CFE_EVS", "CFE_SB", "CFE_TBL", "CFE_TIME")
# The apps of the startup script (bbb_defs/cpu1_cfe_es_startup.scr; SAMPLE_LIB is a library)
STARTUP_APPS = ("SAMPLE_APP", "CI_LAB_APP", "TO_LAB_APP", "SCH_LAB_APP", "BLINKY_APP", "FILE_DL", "MSN_APP")
APPS = CORE_APPS + STARTUP_APPS
CORE_STARTUP = "cFE core"  # Startup shown for a core service (the packet says NOT IN SCRIPT)
# What the ground shows instead (display only)
DISPLAY_NAMES = {"CFE_ES": "ES", "CFE_EVS": "EVS", "CFE_SB": "SB", "CFE_TBL": "TBL", "CFE_TIME": "TIME",
                 "MSN_APP": "MESL_APP", "FILE_DL": "DATA"}

RUNNING = ("NO", "YES")
STARTUP = ("NOT IN SCRIPT", "ENABLED", "DISABLED")
FIELDS = ("Running", "Startup", "Priority", "StackSize", "ExecutionCounter", "ChildTasks")


def display_name(app_name):
    return DISPLAY_NAMES.get(app_name, app_name)


def is_core(app_name):
    return app_name in CORE_APPS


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
