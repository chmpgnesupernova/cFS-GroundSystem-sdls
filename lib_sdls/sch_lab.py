"""SCH_LAB (Heeseung1123/sch_lab 4345ca8): the one telecommand the ground can send, and the
HK telemetry whose rate it changes.

SET_RATE (MID 0x1886, function code 0 not checked, 20 B, payload little endian):
    8-11   HK request MID   the schedule table entry to change (e.g. 0x18D1 = MESL APP)
    12-15  HK telemetry MID 0x0800-0x0FFF; TO_LAB is told to downlink it (ADD_PKT) when the rate is not 0
    16-19  rate             seconds between HK requests, 0 = stop, at most 3600

SCH_LAB has no telemetry of its own and answers SET_RATE only on the satellite console
("SCH Lab: MID 0x18D1 rate 2 s set" / "... rejected"). On the ground the answer is the app's
HK arriving at the new rate. Only apps in its schedule table (APPS) can be changed; rates are
back to the defaults after a cFS restart.

Every other app (HK_APPS, settable False) is not in the table: the cFE core HK and the
SAMPLE_APP / BLINKY HK entries are commented out in sch_lab_table.c, so SCH_LAB never asks for
their HK and refuses SET_RATE for them ("rejected"); SCH_LAB and FILE_DL have no HK at all.
The ground shows their rate as 0.

The rate last set from this ground station is kept in a small JSON file (rates_path) that
the SET_RATE window writes and the HK Rate page reads.
"""

import json
import os
import struct
import tempfile
from pathlib import Path

import file_rx

SCH_LAB_CMD_MID = 0x1886
SET_RATE_CC = 0
MAX_RATE = 3600


class App:
    def __init__(self, name, request_mid, tlm_mid, default_rate, decode=None, settable=True):
        self.name, self.request_mid, self.tlm_mid = name, request_mid, tlm_mid
        self.default_rate, self.decode, self.settable = default_rate, decode, settable


def _u8(p, i):
    return p[i] if len(p) > i else None


def _ci_lab(p):
    """CI_LAB_HkTlm_Payload_t: CommandErrorCounter, CommandCounter, EnableChecksums,
    SocketConnected, Spare1[8], IngestPackets, IngestErrors, Spare2."""
    if len(p) < 16 + 20:
        return {}
    ingest, errors = struct.unpack_from("<II", p, 16 + 12)
    return {"Commands": p[17], "Command errors": p[16], "Ingest packets": ingest, "Ingest errors": errors}


def _to_lab(p):
    """TO_LAB_HkTlm_Payload_t: CommandCounter, CommandErrorCounter."""
    if len(p) < 16 + 2:
        return {}
    return {"Commands": p[16], "Command errors": p[17]}


TEMP_STATUS = ("NORMAL", "HIGH", "LOW", "NO_DATA")


def _mission_app(p):
    """MSN_APP HK (msn_app_msg.h): counters, temperature status, last temperature, limits, period."""
    if len(p) < 16 + 20:
        return {}
    temp, high, low, period = struct.unpack_from("<fiii", p, 16 + 4)
    status = TEMP_STATUS[p[18]] if p[18] < len(TEMP_STATUS) else str(p[18])
    return {"Commands": p[16], "Command errors": p[17], "Temp status": status, "Temperature": f"{temp:.1f} C",
            "TEMP_HIGH": high, "TEMP_LOW": low, "TEMP_PERIOD": period}


# Schedule table entries the ground can change (sch_lab_table.c), with their default rates.
APPS = [
    App("CI_LAB", 0x1885, 0x0884, 8, _ci_lab),
    App("TO_LAB", 0x1881, 0x0880, 8, _to_lab),
    App("MESL APP", 0x18D1, 0x08D0, 4, _mission_app),
]
BY_TLM_MID = {a.tlm_mid: a for a in APPS}

# Every app of the startup script and the cFE core for the HK Rate page, the settable ones last. Not settable: rate 0 (see above). tlm_mid None: the app has no HK.
_SCHEDULED = {a.name: a for a in APPS}
HK_APPS = [
    App("ES", 0x1808, 0x0800, 0, settable=False),
    App("EVS", 0x1809, 0x0801, 0, settable=False),
    App("SB", 0x180B, 0x0803, 0, settable=False),
    App("TBL", 0x180C, 0x0804, 0, settable=False),
    App("TIME", 0x180D, 0x0805, 0, settable=False),
    App("SAMPLE_APP", 0x1883, 0x0883, 0, settable=False),
    App("SCH_LAB", None, None, 0, settable=False),
    App("BLINKY", 0x18B2, 0x08B3, 0, settable=False),
    App("DATA", None, None, 0, settable=False),
    # the ones SET_RATE can change, last
    _SCHEDULED["CI_LAB"],
    _SCHEDULED["TO_LAB"],
    _SCHEDULED["MESL APP"],
]


def rates_path():
    """Per user and per ground station instance (TM port)."""
    import gs_instance  # noqa: PLC0415

    port = gs_instance.tm_port()
    suffix = "" if port == gs_instance.DEFAULT_PORT else f"-{port}"
    return Path(os.environ.get("GS_SCH_RATES") or Path(tempfile.gettempdir()) / f"gs_sch_rates_{os.getuid()}{suffix}.json")


def read_rates(path=None):
    """{request MID: rate} set from the ground since the satellite started (as far as we know)."""
    try:
        return {int(k, 16): v for k, v in json.loads(Path(path or rates_path()).read_text()).items()}
    except (OSError, ValueError, AttributeError):
        return {}


def record_rate(request_mid, rate, path=None):
    path = Path(path or rates_path())
    rates = read_rates(path)
    rates[request_mid] = rate
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps({f"0x{k:04X}": v for k, v in rates.items()}))
    os.replace(tmp, path)


def set_rate_command(request_mid, tlm_mid, rate):
    """SET_RATE packet (20 B). Checks what the satellite checks, so a refused command is not sent."""
    if not 0 < request_mid <= 0xFFFF:
        raise ValueError(f"HK request MID must be 0x0001-0xFFFF, not {request_mid:#x}")
    if not 0 <= rate <= MAX_RATE:
        raise ValueError(f"rate must be 0 (stop) to {MAX_RATE} s, not {rate}")
    if rate and (tlm_mid & ~0x07FF) != 0x0800:
        raise ValueError(f"HK telemetry MID must be 0x0800-0x0FFF, not {tlm_mid:#x}")
    return file_rx.command(SCH_LAB_CMD_MID, SET_RATE_CC, struct.pack("<III", request_mid, tlm_mid, rate))


def decode_hk(packet):
    """(app, {field: value}) for the HK of an app in APPS, else (None, {})."""
    app = BY_TLM_MID.get(file_rx.packet_mid(packet))
    return (app, app.decode(packet)) if app else (None, {})
