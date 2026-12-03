#!/usr/bin/env python3
"""Read camera RAM via the debugbridge patch (vendor PTP operation 0x90D0), over USB or Wi-Fi.

Host side of tools/cave/d7200_0104_debugbridge.S. Speaks raw PTP (libgphoto2 does not
know op 0x90D0) over either transport:
  * USB   - bulk endpoints via pyusb (needs the right cable; stop gvfsd-gphoto2 first).
  * Wi-Fi - PTP-IP over TCP to the camera's Wi-Fi AP (default 192.168.1.1:15740).
Opens a session and issues 0x90D0 with two uint32 parameters (address, length); the
camera returns [address, address+length) in the data phase. Read-only: it never
writes camera memory, and only ever issues GetDeviceInfo, OpenSession, CloseSession
and the 0x90D0 read.

Requires a camera flashed with the debugbridge patch. On a stock camera 0x90D0 returns
Operation_Not_Supported (0x2005) and this tool reports that.

Wi-Fi notes / caveats:
  * Enable the camera's Wi-Fi (Setup menu), join its AP from this machine, then the
    camera is normally at 192.168.1.1. Override with: --wifi 192.168.1.1[:port].
  * The D7200's Wi-Fi may reject an unknown client with PTP-IP Init_Fail -> this tool
    reports "access denied". And the wireless co-processor relays PTP to the body; if
    it filters unknown vendor opcodes, 0x90D0 may never reach the patch. Untested.

Usage:
    # USB (stop gvfs first):
    python3 -I tools/debugbridge.py info
    python3 -I tools/debugbridge.py peek 0x10000000 256
    # Wi-Fi:
    python3 -I tools/debugbridge.py --wifi info
    python3 -I tools/debugbridge.py --wifi 192.168.1.1 peek 0x100f5a74 0x20000 -o ring.bin
    # Persistent session (many ops over ONE session, no reconnect churn):
    python3 -I tools/debugbridge.py --wifi 192.168.1.1 --iface wlp62s0 repl

USB needs pyusb + libusb and raw-device access (udev rule or root). Wi-Fi needs only
a TCP route to the camera (stdlib sockets).
"""
import argparse
import os
import select
import shlex
import socket
import struct
import sys
import time

NIKON_VID = 0x04b0
OP_GET_DEVICE_INFO = 0x1001
OP_OPEN_SESSION = 0x1002
OP_CLOSE_SESSION = 0x1003
OP_PEEK = 0x90d0
RESP_OK = 0x2001
RESP_SESSION_OPEN = 0x201e
PTP_CLASS = 6
CHUNK = 0x8000                       # bytes per peek op (firmware clamps to 0x7fff4)
PTPIP_PORT = 15740
LOGCTL = 0x100a1bb0                  # log control block: [0]=write idx, [2](off 8)=read idx
RING_BASE = 0x100f5a74               # debug log ring: RING_SLOTS slots of SLOT bytes each
RING_SLOTS = 0x800
SLOT = 0x40                          # slot: [0,1]=tag [2]=level [3]=len [4..]=ascii text


class PtpError(Exception):
    pass


def resp_name(code):
    return {0x2001: "OK", 0x2005: "Operation_Not_Supported",
            0x2006: "Parameter_Not_Supported", 0x2007: "Incomplete_Transfer",
            0x201d: "Invalid_Parameter", 0x201e: "Session_Already_Open",
            0x2019: "Session_Not_Open", 0x201f: "Transaction_Cancelled"}.get(code, f"0x{code:04x}")


# ====================================================================== session
class Session:
    """Shared PTP logic. Subclasses implement _operation(), open_session(), close()."""

    opened = False                       # set True once OpenSession succeeds

    def peek(self, addr, length):
        out = bytearray()
        got = 0
        while got < length:
            n = min(CHUNK, length - got)
            data, code, _p = self._operation(OP_PEEK, (addr + got, n))
            if code != RESP_OK:
                raise PtpError(f"peek @0x{addr + got:08x} len {n}: {resp_name(code)}")
            if not data:
                raise PtpError(f"peek @0x{addr + got:08x}: empty data phase")
            out += data
            got += len(data)
            if len(data) < n:            # firmware clamped: stop
                break
        return bytes(out)

    def device_info(self):
        data, code, _p = self._operation(OP_GET_DEVICE_INFO)
        return data, code

    def log_indices(self):
        d = self.peek(LOGCTL, 0x10)
        return struct.unpack_from("<I", d, 0)[0], struct.unpack_from("<I", d, 8)[0]

    def read_slots(self, start_idx, count):
        """Read `count` consecutive ring slots from `start_idx` (handles wrap)."""
        slots, i = [], 0
        while i < count:
            s = (start_idx + i) & (RING_SLOTS - 1)
            run = min(count - i, RING_SLOTS - s)          # contiguous until ring wraps
            data = self.peek(RING_BASE + s * SLOT, run * SLOT)
            slots += [data[k * SLOT:(k + 1) * SLOT] for k in range(run)]
            i += run
        return slots

    def keepalive(self):
        """Answer any keepalive PING so a long idle session is not dropped.
        No-op for transports that don't need one (USB)."""
        return


# ====================================================================== USB
class UsbSession(Session):
    def __init__(self, vid=NIKON_VID, pid=None):
        import usb.core
        import usb.util
        self.usb = usb
        kw = {"idVendor": vid} if pid is None else {"idVendor": vid, "idProduct": pid}
        devs = list(usb.core.find(find_all=True, **kw))
        if not devs:
            raise PtpError(f"no USB device vid=0x{vid:04x}" + (f" pid=0x{pid:04x}" if pid else ""))
        self.dev = devs[0]
        self.intf = self._ptp_interface()
        self._claim()
        self.ep_out, self.ep_in = self._endpoints()
        self.txid = 0

    def _ptp_interface(self):
        usb = self.usb
        for cfg in self.dev:
            for intf in cfg:
                if intf.bInterfaceClass == PTP_CLASS:
                    return intf
        for cfg in self.dev:
            for intf in cfg:
                bulk = [e for e in intf if usb.util.endpoint_type(e.bmAttributes)
                        == usb.util.ENDPOINT_TYPE_BULK]
                if len(bulk) >= 2:
                    return intf
        raise PtpError("no PTP (still-image) interface on the device")

    def _claim(self):
        usb = self.usb
        try:
            if self.dev.is_kernel_driver_active(self.intf.bInterfaceNumber):
                self.dev.detach_kernel_driver(self.intf.bInterfaceNumber)
        except (NotImplementedError, usb.core.USBError):
            pass
        usb.util.claim_interface(self.dev, self.intf.bInterfaceNumber)

    def _endpoints(self):
        usb = self.usb
        out = in_ = None
        for e in self.intf:
            t = usb.util.endpoint_type(e.bmAttributes)
            d = usb.util.endpoint_direction(e.bEndpointAddress)
            if t == usb.util.ENDPOINT_TYPE_BULK and d == usb.util.ENDPOINT_OUT:
                out = e
            elif t == usb.util.ENDPOINT_TYPE_BULK and d == usb.util.ENDPOINT_IN:
                in_ = e
        if not (out and in_):
            raise PtpError("could not find both bulk endpoints")
        return out, in_

    def _read_container(self, want, timeout=8000):
        mp = self.ep_in.wMaxPacketSize or 512
        buf = bytearray(self.ep_in.read(max(mp, want), timeout))
        while len(buf) < 12:
            buf += bytes(self.ep_in.read(mp, timeout))
        total = struct.unpack_from("<I", buf, 0)[0]
        while len(buf) < total:
            need = total - len(buf)
            buf += bytes(self.ep_in.read(((need + mp - 1) // mp) * mp, timeout))
        ctype, code, txid = struct.unpack_from("<HHI", buf, 4)
        return ctype, code, txid, bytes(buf[12:total])

    def _operation(self, opcode, params=(), timeout=8000):
        tx = self.txid
        self.txid += 1
        body = struct.pack("<IHHI", 12 + 4 * len(params), 1, opcode, tx)
        body += b"".join(struct.pack("<I", p & 0xffffffff) for p in params)
        self.ep_out.write(body, timeout)
        ctype, code, _t, payload = self._read_container(0x10000, timeout)
        data = b""
        if ctype == 2:
            data, (ctype, code, _t, rraw) = payload, self._read_container(64, timeout)
        else:
            rraw = payload
        if ctype != 3:
            raise PtpError(f"expected a response container, got type {ctype}")
        rparams = list(struct.unpack_from("<%dI" % (len(rraw) // 4), rraw, 0)) if rraw else []
        return data, code, rparams

    def open_session(self):
        _d, code, _p = self._operation(OP_OPEN_SESSION, (1,))
        if code not in (RESP_OK, RESP_SESSION_OPEN):
            raise PtpError(f"OpenSession failed: {resp_name(code)}")
        self.opened = True

    def close(self, hard=False):
        if self.opened and not hard:
            try:
                self._operation(OP_CLOSE_SESSION, ())
            except Exception:
                pass
        self.opened = False
        self.usb.util.release_interface(self.dev, self.intf.bInterfaceNumber)
        self.usb.util.dispose_resources(self.dev)


# ====================================================================== PTP-IP (Wi-Fi)
# Packet types (ptpip.c):
PKT_INIT_CMD_REQ, PKT_INIT_CMD_ACK = 1, 2
PKT_INIT_EVT_REQ, PKT_INIT_EVT_ACK, PKT_INIT_FAIL = 3, 4, 5
PKT_CMD_REQ, PKT_CMD_RESP, PKT_EVENT = 6, 7, 8
PKT_START_DATA, PKT_DATA, PKT_END_DATA = 9, 10, 12
PKT_PING, PKT_PONG = 13, 14                          # keepalive probe / reply


class PtpIpSession(Session):
    def __init__(self, host="192.168.1.1", port=PTPIP_PORT, hostname="arch", iface=None):
        self.txid = 0
        self.iface = iface
        self.evt = None
        self.cmd = self._connect(host, port)
        try:
            guid = os.urandom(16)
            name = hostname.encode("utf-16-le") + b"\x00\x00"
            body = guid + name + struct.pack("<HH", 0x0000, 0x0001)   # MINOR, MAJOR -> v1.0
            self._send(self.cmd, PKT_INIT_CMD_REQ, body)
            typ, data = self._recv(self.cmd)
            if typ == PKT_INIT_FAIL:
                raise PtpError("PTP-IP Init_Fail (access denied) - the camera refused the client")
            if typ != PKT_INIT_CMD_ACK:
                raise PtpError(f"expected Init_Command_Ack, got packet type {typ}")
            conn = struct.unpack_from("<I", data, 0)[0]
            # second TCP connection for events
            self.evt = self._connect(host, port)
            self._send(self.evt, PKT_INIT_EVT_REQ, struct.pack("<I", conn))
            typ, _d = self._recv(self.evt)
            if typ != PKT_INIT_EVT_ACK:
                raise PtpError(f"expected Init_Event_Ack, got packet type {typ}")
        except BaseException:          # never leak a half-open session on the camera
            self.close()
            raise

    def _connect(self, host, port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if self.iface:                      # force egress NIC when another shares the subnet
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                         self.iface.encode() + b"\x00")
        s.settimeout(10)
        s.connect((host, port))
        return s

    @staticmethod
    def _send(sock, ptype, body):
        sock.sendall(struct.pack("<II", 8 + len(body), ptype) + body)

    @staticmethod
    def _recvall(sock, n):
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise PtpError("connection closed by camera")
            buf += chunk
        return bytes(buf)

    def _recv(self, sock):
        hdr = self._recvall(sock, 8)
        length, ptype = struct.unpack("<II", hdr)
        body = self._recvall(sock, length - 8) if length > 8 else b""
        return ptype, body

    def _operation(self, opcode, params=(), timeout=10):
        tx = self.txid
        self.txid += 1
        # Operation Request: dataphase(1=data-in/none), code, transid, params
        body = struct.pack("<IHI", 1, opcode, tx) + b"".join(
            struct.pack("<I", p & 0xffffffff) for p in params)
        self._send(self.cmd, PKT_CMD_REQ, body)
        data = bytearray()
        while True:
            typ, b = self._recv(self.cmd)
            if typ == PKT_START_DATA:                 # [0]transid [4]totallen [8]unknown
                pass
            elif typ in (PKT_DATA, PKT_END_DATA):     # [0]transid [4:]payload
                data += b[4:]
            elif typ == PKT_CMD_RESP:                 # [0]code(u16) [2]transid(u32) [6:]params
                code = struct.unpack_from("<H", b, 0)[0]
                rparams = list(struct.unpack_from("<%dI" % ((len(b) - 6) // 4), b, 6)) \
                    if len(b) >= 10 else []
                return bytes(data), code, rparams
            elif typ == PKT_INIT_FAIL:
                raise PtpError("PTP-IP Init_Fail during operation")
            else:
                raise PtpError(f"unexpected PTP-IP packet type {typ} during operation")

    def open_session(self):
        _d, code, _p = self._operation(OP_OPEN_SESSION, (1,))
        if code not in (RESP_OK, RESP_SESSION_OPEN):
            raise PtpError(f"OpenSession failed: {resp_name(code)}")
        self.opened = True

    def close(self, hard=False):
        clean = False
        if self.opened and not hard:
            try:
                self.cmd.settimeout(2)             # snappy teardown, don't hang 10s on a dead link
                self._operation(OP_CLOSE_SESSION, ())
                clean = True
            except Exception:
                pass
        self.opened = False
        rst = hard or not clean                    # no clean close -> RST so the camera frees its slot
        for s in (getattr(self, "cmd", None), getattr(self, "evt", None)):
            if not s:
                continue
            if rst:
                try:                               # SO_LINGER 0 => close() sends a TCP RST
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                except Exception:
                    pass
            try:
                s.close()
            except Exception:
                pass

    def keepalive(self):
        """Drain the event socket without blocking and PONG any PING, so the
        camera does not drop a long idle session. Safe to call as often as you
        like; returns at once when nothing is waiting."""
        if not self.evt:
            return
        while select.select([self.evt], [], [], 0)[0]:
            typ, _body = self._recv(self.evt)      # select said a whole packet is pending
            if typ == PKT_PING:
                self._send(self.evt, PKT_PONG, b"")


# ====================================================================== CLI
def hexdump(data, base):
    for off in range(0, len(data), 16):
        row = data[off:off + 16]
        hexs = " ".join(f"{b:02x}" for b in row)
        asci = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        print(f"{base + off:08x}  {hexs:<47}  {asci}")


def decode_slot(slot):
    """-> (tag0, tag1, level, text) for a log slot, or None if empty / invalid."""
    level, length = slot[2], slot[3]
    if length == 0 or length > SLOT - 4:
        return None
    text = "".join(chr(b) if 32 <= b < 127 or b == 9 else "." for b in slot[4:4 + length])
    return slot[0], slot[1], level, text


def print_slot(idx, slot, min_level=None):
    dec = decode_slot(slot)
    if dec is None:
        return
    t0, t1, level, text = dec
    if min_level is not None and level < min_level:
        return
    print(f"{idx:6d} L{level:<3d} {t0:02x}{t1:02x}  {text}")


def do_log(cam, a):
    wi, ri = cam.log_indices()
    if wi == 0:
        print("# log ring is empty (write index 0) - nothing has been logged, or logging is off",
              file=sys.stderr)
    oldest = max(0, wi - RING_SLOTS)
    start = oldest if a.all else max(oldest, wi - a.tail)
    print(f"# log ring: write={wi} read={ri}, showing {start}..{wi - 1}", file=sys.stderr)
    for idx, slot in zip(range(start, wi), cam.read_slots(start, wi - start)):
        print_slot(idx, slot, a.min_level)
    if not a.follow:
        return
    last = wi
    print(f"# following (every {a.interval}s, Ctrl-C to stop) ...", file=sys.stderr)
    try:
        while True:
            time.sleep(a.interval)
            wi, _ri = cam.log_indices()
            if wi <= last:
                continue
            start = max(last, wi - RING_SLOTS)       # clamp if we fell >1 ring behind
            for idx, slot in zip(range(start, wi), cam.read_slots(start, wi - start)):
                print_slot(idx, slot, a.min_level)
            last = wi
    except KeyboardInterrupt:
        print("\n# stopped", file=sys.stderr)


class _ReplError(Exception):
    """A bad REPL command line: reported to the prompt, never fatal."""


class _SoftParser(argparse.ArgumentParser):
    """argparse for one REPL line: raise instead of killing the process."""

    def error(self, message):
        raise _ReplError(message)

    def exit(self, status=0, message=None):
        raise _ReplError(message or "")


REPL_HELP = (
    "commands (one per line):\n"
    "  peek ADDR LEN [-o FILE]            read RAM: hex dump, or raw bytes to FILE\n"
    "  log [-n N] [--all] [--min-level L] decode the debug log ring\n"
    "  info                               GetDeviceInfo (liveness check)\n"
    "  help                               show this help\n"
    "  quit | exit | Ctrl-D               close the session cleanly and leave"
)


def _repl_peek(cam, parser, args):
    a = parser.parse_args(args)
    t0 = time.time()
    data = cam.peek(a.addr, a.length)
    dt = time.time() - t0
    if a.out:
        with open(a.out, "wb") as fh:
            fh.write(data)
        print(f"wrote {len(data)} bytes from 0x{a.addr:08x} to {a.out} "
              f"({len(data) / max(dt, 1e-6) / 1024:.0f} KiB/s)")
    else:
        hexdump(data, a.addr)


def _repl_input(cam, idle, prompt="peek> "):
    """Read one stdin line, calling cam.keepalive() every `idle` seconds while
    waiting so an idle session stays warm. Returns the line; raises EOFError."""
    sys.stderr.write(prompt)
    sys.stderr.flush()
    while True:
        if select.select([sys.stdin], [], [], idle)[0]:
            line = sys.stdin.readline()
            if line == "":                         # Ctrl-D / closed stdin
                raise EOFError
            return line
        cam.keepalive()                            # idle tick: PONG any PING, hold the slot


def do_repl(cam, a):
    """One session, many ops. Read commands from stdin and run them against the
    SAME cam object; only quit/EOF or a fatal OSError tears the session down."""
    pk = _SoftParser(prog="peek", add_help=False)
    pk.add_argument("addr", type=lambda s: int(s, 0))
    pk.add_argument("length", type=lambda s: int(s, 0))
    pk.add_argument("-o", "--out")
    lg = _SoftParser(prog="log", add_help=False)
    lg.add_argument("-n", "--tail", type=int, default=50)
    lg.add_argument("--all", action="store_true")
    lg.add_argument("--min-level", type=int, default=None, dest="min_level")
    print("# persistent session open - one PTP-IP session, many ops. "
          "'help' for commands, 'quit'/Ctrl-D to leave.", file=sys.stderr)
    while True:
        cam.keepalive()                            # answer any PING before we block on input
        try:
            line = _repl_input(cam, a.idle)
        except EOFError:
            print(file=sys.stderr)
            break
        line = line.strip()
        if not line:
            continue
        try:
            toks = shlex.split(line)
        except ValueError as e:
            print(f"parse error: {e}", file=sys.stderr)
            continue
        if not toks:
            continue
        cmd, rest = toks[0], toks[1:]
        if cmd in ("quit", "exit"):
            break
        try:
            if cmd == "help":
                print(REPL_HELP, file=sys.stderr)
            elif cmd == "info":
                data, code = cam.device_info()
                print(f"GetDeviceInfo: {resp_name(code)}, {len(data)} bytes")
            elif cmd == "peek":
                _repl_peek(cam, pk, rest)
            elif cmd == "log":
                largs = lg.parse_args(
                    rest, namespace=argparse.Namespace(follow=False, interval=1.0))
                do_log(cam, largs)
            else:
                print(f"unknown command '{cmd}' (try 'help')", file=sys.stderr)
        except (PtpError, _ReplError) as e:
            print(f"error: {e}", file=sys.stderr)   # one bad op: report, stay in the session


def parse_host(s):
    if not s:
        return "192.168.1.1", PTPIP_PORT
    if ":" in s:
        h, p = s.rsplit(":", 1)
        return h, int(p)
    return s, PTPIP_PORT


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--wifi", nargs="?", const="", metavar="HOST[:PORT]",
                    help="use Wi-Fi/PTP-IP (default host 192.168.1.1:15740) instead of USB")
    ap.add_argument("--iface", metavar="NAME",
                    help="bind the Wi-Fi socket to this NIC (e.g. wlp62s0) when another "
                         "interface shares the camera's subnet")
    ap.add_argument("--vid", type=lambda s: int(s, 0), default=NIKON_VID, help="USB vendor id")
    ap.add_argument("--pid", type=lambda s: int(s, 0), default=None, help="USB product id")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="GetDeviceInfo (connectivity test)")
    p = sub.add_parser("peek", help="read camera RAM")
    p.add_argument("addr", type=lambda s: int(s, 0))
    p.add_argument("length", type=lambda s: int(s, 0))
    p.add_argument("-o", "--out", help="write raw bytes to this file instead of a hex dump")
    pl = sub.add_parser("log", help="decode and print the camera's debug log ring")
    pl.add_argument("-n", "--tail", type=int, default=50, help="show the last N entries (default 50)")
    pl.add_argument("--all", action="store_true", help="show the whole ring, not just the tail")
    pl.add_argument("-f", "--follow", action="store_true",
                    help="keep polling for new entries (Ctrl-C to stop)")
    pl.add_argument("--interval", type=float, default=1.0, help="seconds between polls in --follow")
    pl.add_argument("--min-level", type=int, default=None, dest="min_level",
                    help="hide entries whose level byte is below this")
    pr = sub.add_parser("repl", help="persistent session: open once, then run many "
                        "peek/log/info commands over the SAME session")
    pr.add_argument("--idle", type=float, default=5.0,
                    help="seconds between keepalive PONGs while idle at the prompt")
    a = ap.parse_args(argv)

    try:
        if a.wifi is not None:
            host, port = parse_host(a.wifi)
            via = f" via {a.iface}" if a.iface else ""
            print(f"connecting PTP-IP to {host}:{port}{via} ...", file=sys.stderr)
            cam = PtpIpSession(host, port, iface=a.iface)
        else:
            try:
                import usb.core  # noqa: F401
            except ImportError:
                sys.exit("USB needs pyusb (pip install pyusb); or use --wifi")
            cam = UsbSession(a.vid, a.pid)
    except PtpError as e:
        sys.exit(f"connect failed: {e}")
    except OSError as e:
        sys.exit(f"connect failed: {e}")

    rc, hard = 0, False
    try:
        cam.open_session()
        if a.cmd == "info":
            data, code = cam.device_info()
            print(f"GetDeviceInfo: {resp_name(code)}, {len(data)} bytes of device info")
            print("session OK - the camera is talking PTP. Try: peek 0x10000000 256")
        elif a.cmd == "peek":
            t0 = time.time()
            data = cam.peek(a.addr, a.length)
            dt = time.time() - t0
            if a.out:
                with open(a.out, "wb") as fh:
                    fh.write(data)
                print(f"wrote {len(data)} bytes from 0x{a.addr:08x} to {a.out} "
                      f"({len(data) / max(dt, 1e-6) / 1024:.0f} KiB/s)")
            else:
                hexdump(data, a.addr)
        elif a.cmd == "log":
            do_log(cam, a)
        elif a.cmd == "repl":
            do_repl(cam, a)
    except (PtpError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        rc, hard = 1, True              # link likely broken -> RST so the camera frees its session
    except KeyboardInterrupt:
        print("\n# interrupted", file=sys.stderr)
        rc = 130                        # link probably fine -> graceful CloseSession (RST if it stalls)
    finally:
        cam.close(hard=hard)            # ALWAYS tear down: never leave a session open on the camera
    return rc


if __name__ == "__main__":
    sys.exit(main())
