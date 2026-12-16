"""File relay for the Ground System windows: the uplink commands, the chunk plan, and the
small state file the telemetry window shares with the command window.

Uplink (FILE_DL relay engine, MID 0x18C3, apps/file_dl/README.md 2.3), all big endian:
    CC 1 START   Filename[64] (/cf/relay/<name>), FileSize[4], Crc32[4], DestTag, Spare[3]   84 B
    CC 2 DATA    Offset[4] (multiple of 960), DataLength[2], Spare[2], Data[<= 960]        16 + n
    CC 3 END     -> status 0x08C2: missing ranges, or the CRC check starts                       8 B
    CC 4 STATUS  -> status 0x08C2 again                                                          8 B
    CC 5 CANCEL  drops the transfer and its .part file                                           8 B
plus TO_LAB 0x1880 CC 6 OUTPUT_ENABLE dest_IP[16] (main TM destination, port 1235).
The receiving side's commands (ADD_DEST, DONE, REMOVE_DEST, RESEND) are in file_rx.py.

State file (JSON, written by the File telemetry window, read by the command window):
    {"time": <unix s>, "transmit": <file_rx.parse_status dict or null>,
     "receive": {"name", "size", "received", "missing": [[off, len], ...], "end_crc",
                 "file_crc", "state", "verified", "path", "dest_tag"} or null}
Path: $GS_FILE_RELAY_STATE, default /tmp/gs_file_relay_<uid>.json.
"""

import json
import os
import tempfile
import zlib
from pathlib import Path

import file_rx

FILE_RELAY_CMD_MID = 0x18C3
FILE_UPLOAD_CMD_MID = 0x18C2  # the same engine, files kept in /cf/inbox (START 80 B, no DestTag)
RELAY_START_CC, RELAY_DATA_CC, RELAY_END_CC, RELAY_STATUS_CC, RELAY_CANCEL_CC = 1, 2, 3, 4, 5
TO_OUTPUT_ENABLE_CC = 6

CHUNK = 960  # FILE_UL_CHUNK_SIZE
MAX_FILE_SIZE = 4 * 1024 * 1024  # FILE_UL_MAX_FILE_SIZE
MAX_NAME = 14  # OS_MAX_FILE_NAME 20 with ".part" and its NUL
RELAY_DIR = "/cf/relay/"
UPLOAD_DIR = "/cf/inbox/"
CMD_GAP = 0.02  # seconds between commands (README 5.6)


# ---------------------------------------------------------------- commands


def output_enable_command(ip):
    raw = ip.encode()
    if len(raw) > 15:
        raise ValueError(f"IP address too long: {ip}")
    return file_rx.command(file_rx.TO_LAB_CMD_MID, TO_OUTPUT_ENABLE_CC, raw.ljust(16, b"\0"))


def relay_start_command(name, size, crc32, dest_tag):
    path = (RELAY_DIR + name).encode()
    if len(path) > 63:
        raise ValueError(f"path too long: {RELAY_DIR + name}")
    payload = (path.ljust(64, b"\0") + size.to_bytes(4, "big") + crc32.to_bytes(4, "big")
               + bytes([dest_tag & 0xFF]) + bytes(3))
    return file_rx.command(FILE_RELAY_CMD_MID, RELAY_START_CC, payload)


def upload_start_command(name, size, crc32):
    """Upload START (0x18C2 CC1, 80 B): Filename[64] (/cf/inbox/<name>), FileSize[4], Crc32[4]."""
    path = (UPLOAD_DIR + name).encode()
    if len(path) > 63:
        raise ValueError(f"path too long: {UPLOAD_DIR + name}")
    payload = path.ljust(64, b"\0") + size.to_bytes(4, "big") + crc32.to_bytes(4, "big")
    return file_rx.command(FILE_UPLOAD_CMD_MID, RELAY_START_CC, payload)


def data_command(offset, chunk, mid=FILE_RELAY_CMD_MID):
    if not 0 < len(chunk) <= CHUNK or offset % CHUNK:
        raise ValueError(f"bad chunk: offset {offset}, {len(chunk)} B")
    payload = offset.to_bytes(4, "big") + len(chunk).to_bytes(2, "big") + bytes(2) + chunk
    return file_rx.command(mid, RELAY_DATA_CC, payload)


def end_command(mid=FILE_RELAY_CMD_MID):
    return file_rx.command(mid, RELAY_END_CC)


def status_command(mid=FILE_RELAY_CMD_MID):
    return file_rx.command(mid, RELAY_STATUS_CC)


def cancel_command(mid=FILE_RELAY_CMD_MID):
    return file_rx.command(mid, RELAY_CANCEL_CC)


class Engine:
    """Where an uplinked file goes: UPLOAD (/cf/inbox, status 0x08C1) or RELAY (/cf/relay, sent
    on to DestTag, status 0x08C2). Same commands, only the START differs."""

    def __init__(self, name, cmd_mid, status_mid, directory, relay):
        self.name, self.cmd_mid, self.status_mid, self.directory, self.relay = (name, cmd_mid, status_mid,
                                                                                 directory, relay)

    def start_command(self, upload, dest_tag=0):
        if self.relay:
            return relay_start_command(upload.name, upload.size, upload.crc32, dest_tag)
        return upload_start_command(upload.name, upload.size, upload.crc32)


UPLOAD = Engine("UPLINK", FILE_UPLOAD_CMD_MID, file_rx.FILE_UL_STATUS_TLM_MID, UPLOAD_DIR, relay=False)
RELAY = Engine("RELAY", FILE_RELAY_CMD_MID, file_rx.FILE_RELAY_STATUS_TLM_MID, RELAY_DIR, relay=True)


# ---------------------------------------------------------------- upload file


class UploadFile:
    """A ground file checked for the relay: name, data, size, crc32."""

    def __init__(self, path, directory=RELAY_DIR):
        self.directory = directory
        path = Path(path)
        if not path.is_file():
            raise ValueError(f"no such file: {path}")
        name = path.name
        if not name or len(name.encode()) > MAX_NAME:
            raise ValueError(f"file name '{name}' must be 1 to {MAX_NAME} bytes (on board it gets .part)")
        data = path.read_bytes()
        if not 0 < len(data) <= MAX_FILE_SIZE:
            raise ValueError(f"file size must be 1 B to 4 MiB, not {len(data)} B")
        self.path, self.name, self.data = path, name, data
        self.size = len(data)
        self.crc32 = zlib.crc32(data) & 0xFFFFFFFF

    @property
    def board_name(self):
        return self.directory + self.name

    def chunk(self, offset):
        return self.data[offset : offset + CHUNK]


def plan_chunks(size, gaps=None):
    """Chunk offsets to send: every chunk, or only the chunks that cover `gaps`
    [(offset, length)] (the status after END lists what is missing)."""
    if not gaps:
        return list(range(0, size, CHUNK))
    offsets = set()
    for off, length in gaps:
        start = (off // CHUNK) * CHUNK
        for o in range(start, min(off + length, size), CHUNK):
            offsets.add(o)
    return sorted(offsets)


def gaps_for(upload, status):
    """The missing ranges a status lists for this upload (same file, still RECEIVING),
    else None (send everything)."""
    if not status or upload is None:
        return None
    if status.get("name") != upload.board_name or status.get("size") != upload.size:
        return None
    if status.get("state") != "RECEIVING" or not status.get("gaps"):
        return None
    return [tuple(g) for g in status["gaps"]]


# ---------------------------------------------------------------- state file


def state_path():
    return Path(os.environ.get("GS_FILE_RELAY_STATE")
                or Path(tempfile.gettempdir()) / f"gs_file_relay_{os.getuid()}.json")


def write_state(state, path=None):
    """Atomic write (tmp file + rename): the command window never reads half a file."""
    path = Path(path or state_path())
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(state))
    os.replace(tmp, path)


def read_state(path=None):
    try:
        return json.loads(Path(path or state_path()).read_text())
    except (OSError, ValueError):
        return None


def receive_state(rx):
    """file_rx.FileReceiver -> the "receive" part of the state file."""
    if rx is None or rx.state == file_rx.IDLE:
        return None
    return {"name": rx.name, "size": rx.size, "received": rx.received, "started": rx.started,
            "missing": [list(g) for g in rx.missing()], "end_crc": rx.end_crc,
            "file_crc": rx.file_crc, "state": rx.state, "verified": rx.verified,
            "path": str(rx.path) if rx.path else None, "dest_tag": rx.dest_tag}


# ---------------------------------------------------------------- sending


class TcSender:
    """Sends command packets as TC frames (sdlp_link.encapsulate_tc) to CI_LAB over UDP."""

    def __init__(self, host, port=1234, source="FileRelay"):
        import socket  # noqa: PLC0415

        import sdlp_link  # noqa: PLC0415

        self.host, self.port, self.source = host, port, source
        self._link = sdlp_link
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def send(self, packet):
        """Returns None when sent, else the reason it was not."""
        try:
            frame = self._link.encapsulate_tc(packet, source=self.source)
        except self._link.SdlpError as exc:
            return str(exc)
        try:
            self._sock.sendto(frame, (self.host, self.port))
        except OSError as exc:
            return str(exc)
        return None

    def close(self):
        self._sock.close()


def send_chunks(send, upload, offsets, sleep, progress=None, stopped=lambda: False, mid=FILE_RELAY_CMD_MID):
    """DATA for each offset, CMD_GAP apart. send(packet) -> None or an error text.
    progress(done, total) after each chunk. Returns (sent, error or None)."""
    for i, off in enumerate(offsets, 1):
        if stopped():
            return i - 1, "stopped"
        error = send(data_command(off, upload.chunk(off), mid))
        if error:
            return i - 1, error
        if progress:
            progress(i, len(offsets))
        sleep(CMD_GAP)
    return len(offsets), None


# ---------------------------------------------------------------- automatic uplink (START only)

STATUS_WAIT = 3.0  # s for a status after END / STATUS before asking again
STATUS_ASKS = 3  # STATUS commands before giving up on a status
MAX_ROUNDS = 20  # END rounds (each resends what the status lists missing)
VERIFY_RATE = 16 * CHUNK / 0.1  # B/s the satellite reads back (FILE_UL_VERIFY_CHUNKS per 100 ms)


class StatusBox:
    """The latest upload / relay status and a counter, filled by the zmq listener thread and
    waited on by the upload thread."""

    def __init__(self):
        import threading  # noqa: PLC0415

        self._cond = threading.Condition()
        self.seq = 0
        self.status = None

    def put(self, status):
        with self._cond:
            self.seq += 1
            self.status = status
            self._cond.notify_all()

    def wait(self, after, timeout):
        """The status once its counter is past `after`, else None after `timeout` s."""
        with self._cond:
            self._cond.wait_for(lambda: self.seq > after, timeout)
            return self.status if self.seq > after else None


class AutoUpload:
    """Sends one file to the upload or relay engine from a single START:

        START, STATUS        the status must show this file RECEIVING (else busy / refused)
        DATA x n             every chunk (only the missing ones when an earlier try left a part)
        END                  status RECEIVING + gaps -> DATA for the gaps, END again
                             status VERIFYING        -> wait for the satellite's own status
                             status COMPLETE         -> done (a relay file then goes down)
                             status FAILED           -> stop (the file did not check out on board)
    stop() makes the run send CANCEL and return. report(text) gets each step,
    progress(bytes_done, size) the bytes sent or (from the status) on board."""

    def __init__(self, send, upload, box, engine=RELAY, dest_tag=0, report=print, progress=None, sleep=None):
        import time  # noqa: PLC0415

        self.send, self.upload, self.box, self.engine, self.dest_tag = send, upload, box, engine, dest_tag
        self.report = report
        self.progress = progress or (lambda done, size: None)
        self.sleep = sleep or time.sleep
        self.stopped = False

    def stop(self):
        self.stopped = True

    def _send(self, packet, what):
        error = self.send(packet)
        if error:
            raise _UploadError(f"{what} not sent: {error}")
        self.sleep(CMD_GAP)

    def _ours(self, s):
        u = self.upload
        return s["name"] == u.board_name and s["size"] == u.size and s["expected_crc"] == u.crc32

    def _wait(self, after, timeout=None):
        """A status newer than `after`; asks with STATUS when none comes in `timeout` s."""
        timeout = STATUS_WAIT if timeout is None else timeout
        for attempt in range(STATUS_ASKS + 1):
            if attempt:
                after = self.box.seq
                self._send(status_command(self.engine.cmd_mid), "STATUS")
            waited = 0.0
            while waited < timeout:
                if self.stopped:
                    raise _Stopped()
                step = min(0.2, timeout - waited)
                status = self.box.wait(after, step)
                if status is not None:
                    return status
                waited += step
        raise _UploadError(f"no {hex(self.engine.status_mid)} status from the satellite: is telemetry sent "
                           "to this station (OUTPUT_ENABLE) and the Telemetry System running?")

    def _data(self, offsets):
        u = self.upload
        for i, off in enumerate(offsets, 1):
            if self.stopped:
                raise _Stopped()
            self._send(data_command(off, u.chunk(off), self.engine.cmd_mid), "DATA")
            if i % 8 == 0 or i == len(offsets):
                self.report(f"DATA {i}/{len(offsets)}")
            self.progress(min(off + CHUNK, u.size) if len(offsets) == len(plan_chunks(u.size)) else None, u.size)

    def run(self):
        """Returns (ok, message)."""
        try:
            return True, self._run()
        except _Stopped:
            self.send(cancel_command(self.engine.cmd_mid))
            return False, "stopped: transfer cancelled on board"
        except _UploadError as exc:
            return False, str(exc)

    def _run(self):
        u, cmd = self.upload, self.engine.cmd_mid
        tag = f", tag {self.dest_tag}" if self.engine.relay else ""
        after = self.box.seq
        self._send(self.engine.start_command(u, self.dest_tag), "START")
        self._send(status_command(cmd), "STATUS")
        s = self._wait(after)
        if not self._ours(s):
            if s["state"] in ("RECEIVING", "VERIFYING"):
                raise _UploadError(f"satellite busy: {s['name']} is still being uploaded")
            raise _UploadError(f"START not accepted ({self.engine.name} {s['state']})")
        self.report(f"START {u.board_name} accepted ({u.size} B{tag})")

        gaps = s["gaps"] if s["state"] == "RECEIVING" and 0 < s["received"] and s["total_gaps"] <= len(s["gaps"]) \
            else None  # a part left by an earlier try: send only what it misses
        if s["state"] == "RECEIVING":
            self._data(plan_chunks(u.size, gaps))

        for _ in range(MAX_ROUNDS):
            after = self.box.seq
            if s["state"] == "RECEIVING":
                self._send(end_command(cmd), "END")
                s = self._wait(after)
            if not self._ours(s):
                raise _UploadError(f"{self.engine.name} now shows {s['name'] or 'no file'} ({s['state']})")
            self.progress(s["received"], u.size)
            if s["state"] == "RECEIVING":
                self.report(f"{s['size'] - s['received']} B missing on board, sending again")
                self._data(plan_chunks(u.size, s["gaps"] or None))
            elif s["state"] == "VERIFYING":
                self.report("all data on board, satellite is checking the file")
                s = self._wait(self.box.seq, timeout=STATUS_WAIT + u.size / VERIFY_RATE)
            elif s["state"] == "COMPLETE":
                self.progress(u.size, u.size)
                return f"{u.board_name} uploaded and checked on board ({u.size} B)"
            elif s["state"] == "FAILED":
                raise _UploadError(f"{u.board_name} did not check out on board: START again")
            else:
                raise _UploadError(f"transfer ended on board ({s['state']})")
        raise _UploadError(f"still incomplete after {MAX_ROUNDS} rounds")


class _UploadError(Exception):
    pass


class _Stopped(Exception):
    pass


# ---------------------------------------------------------------- automatic downlink (START only)

DL_FIRST_WAIT = 10.0  # s for the file's START segment to show up in the DATA telemetry window
DL_QUIET = 3.0  # s without progress before asking for the missing ranges again
DL_MAX_ROUNDS = 10  # RESEND rounds


class AutoDownlink:
    """Gets one file down from a single START, by watching the state file of the DATA
    telemetry window (it receives and saves the segments):

        START                 the satellite sends the file on 0x08C0
        quiet, ranges missing -> RESEND them (up to 64 per round)
        COMPLETE              -> DONE with the CRC of the received file (the satellite closes it)
        CRC_MISMATCH          -> stop (START again)
    read_state() -> the state dict, clock() -> unix time; both replaceable for tests."""

    def __init__(self, send, board_path, report=print, read=None, sleep=None, clock=None):
        import time  # noqa: PLC0415

        self.send, self.board_path, self.report = send, board_path, report
        self.read = read or read_state
        self.sleep = sleep or time.sleep
        self.clock = clock or time.time
        self.stopped = False
        self.name = file_rx.safe_name(board_path.rsplit("/", 1)[-1])

    def stop(self):
        self.stopped = True

    def _send(self, packet, what):
        error = self.send(packet)
        if error:
            raise _UploadError(f"{what} not sent: {error}")
        self.sleep(CMD_GAP)

    def _rx(self, since):
        rx = (self.read() or {}).get("receive")
        if rx and rx.get("name") == self.name and (rx.get("started") or 0) >= since:
            return rx
        return None

    def run(self):
        try:
            return True, self._run()
        except _Stopped:
            return False, "stopped"
        except _UploadError as exc:
            return False, str(exc)

    def _run(self):
        t0 = self.clock() - 1.0  # the window may stamp START a little before our clock reads
        self._send(file_rx.start_command(self.board_path), "START")
        self.report(f"START {self.board_path} sent, waiting for the file")
        rx, last_change, last_received, rounds = None, self.clock(), -1, 0
        while True:
            if self.stopped:
                raise _Stopped()
            self.sleep(0.2)
            now = self.clock()
            rx = self._rx(t0) or rx
            if rx is None:
                if now - last_change > DL_FIRST_WAIT:
                    raise _UploadError("no START segment seen: is the DATA telemetry window open and "
                                       "telemetry sent to this station (ADD_DEST / OUTPUT_ENABLE)?")
                continue
            if rx["received"] != last_received:
                last_received, last_change = rx["received"], now
                self.report(f"{rx['received']}/{rx['size']} B received")
            if rx["state"] == file_rx.COMPLETE:
                self._send(file_rx.done_command(rx["file_crc"]), "DONE")
                return f"{self.name} received ({rx['size']} B, crc {rx['file_crc']:08x}), DONE sent"
            if rx["state"] == file_rx.CRC_MISMATCH:
                raise _UploadError(f"{self.name}: CRC does not match END: START again")
            if now - last_change > DL_QUIET:
                missing = [tuple(g) for g in rx.get("missing") or []][:file_rx.FILE_DL_MAX_RESENDS]
                if not missing:
                    raise _UploadError(f"{self.name}: every byte is here but END never came: DONE by hand "
                                       "with the CRC (Refresh)")
                if rounds >= DL_MAX_ROUNDS:
                    raise _UploadError(f"{self.name}: still {len(rx['missing'])} range(s) missing after "
                                       f"{DL_MAX_ROUNDS} RESEND rounds")
                rounds += 1
                for off, length in missing:
                    self._send(file_rx.resend_command(off, length), "RESEND")
                self.report(f"RESEND round {rounds}: {len(missing)} range(s)")
                last_change = now
