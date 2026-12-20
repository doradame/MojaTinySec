# SPDX-License-Identifier: MIT
"""Optional isolated packet reader. Only bounded DNS and ClientHello metadata leave this process."""

import ctypes as c
import ipaddress
import json
import os
import socket
import struct
import time

from .names import domain, require

PATH = "/run/mojatinysec-names.sock"
LIMIT = 16384


class Reader:
    def __init__(self, data):
        self.data, self.i = data, 0

    def take(self, n):
        self.i += n
        require(self.i <= len(self.data))
        return self.data[self.i-n:self.i]

    def num(self, n=2):
        return int.from_bytes(self.take(n), "big")

    def vector(self, n=2):
        return self.take(self.num(n))

    def more(self):
        return self.i < len(self.data)

    def name(self):
        labels = []
        end = None
        for _ in range(64):
            size = self.num(1)
            if not size:
                if end:
                    self.i = end
                return b".".join(labels).decode("ascii").lower()
            if size >= 192:
                target = (size & 63)*256+self.num(1)
                require(12 <= target < self.i-2)
                end = end or self.i
                self.i = target
            else:
                require(size < 64)
                part = self.take(size)
                require(b"." not in part)
                labels.append(part)
        raise ValueError("DNS name limit")


def dns(data):
    r = Reader(data)
    ident, flags = r.num(), r.num()
    require(not flags & 0x7a0f and r.num() == 1)
    answers = r.num()
    require(answers <= 64)
    r.take(4)
    name = domain(r.name())
    kind = r.num()
    require(kind in (1, 28) and r.num() == 1)
    question = (ident, name, kind)
    if not flags & 0x8000:
        require(not answers)
        return question, None
    aliases, ips = {}, {}
    for _ in range(answers):
        owner, rr, cls, ttl, size = r.name(), r.num(), r.num(), r.num(4), r.num()
        if cls == 1 and rr == 5:
            start = r.i
            target = domain(r.name())
            require(r.i-start == size and owner not in aliases)
            aliases[owner] = target, ttl
        else:
            body = r.take(size)
            if cls == 1 and rr == kind and size == (4 if rr == 1 else 16):
                ips.setdefault(owner, []).append((str(ipaddress.ip_address(body)), ttl))
    left = 3600
    visited = set()
    for _ in range(9):
        require(name not in visited)
        visited.add(name)
        if name not in aliases:
            return question, [(ip, min(left, ttl)) for ip, ttl in ips.get(name, []) if left and ttl]
        require(name not in ips)
        name, ttl = aliases[name]
        left = min(left, ttl)
    raise ValueError("DNS alias limit")


def hello(data):
    # Return None while more records are needed.
    body = bytearray()
    for _ in range(16):
        if len(data) < 5:
            return None
        require(data[:2] == b"\x16\x03")
        size = int.from_bytes(data[3:5], "big")
        require(0 < size <= LIMIT)
        if len(data) < size+5:
            return None
        body.extend(data[5:5+size])
        data = data[5+size:]
        require(body[0] == 1)
        if len(body) < 4:
            continue
        length = int.from_bytes(body[1:4], "big")
        require(length <= LIMIT)
        if len(body) >= length+4:
            break
    else:
        raise ValueError("TLS record limit")
    r = Reader(bytes(body[4:4+length]))
    r.take(34)
    require(len(r.vector(1)) <= 32)
    suites = r.vector()
    require(suites and len(suites) % 2 == 0 and r.vector(1))
    ext = Reader(r.vector() if r.more() else b"")
    require(not r.more())
    seen = set()
    name = ""
    while ext.more():
        code, raw = ext.num(), ext.vector()
        require(code not in seen and len(seen) < 128)
        seen.add(code)
        if code == 0:
            s = Reader(raw)
            names = Reader(s.vector())
            require(not s.more() and names.num(1) == 0)
            value = names.vector().decode("ascii")
            require(not value.endswith(".") and not names.more())
            name = domain(value)
    if 0xfe0d in seen:
        return "outer_only", ""
    return ("visible", name) if name else ("absent", "")


def packet(raw):
    version = raw[0] >> 4
    if version == 4:
        offset = (raw[0] & 15)*4
        require(offset >= 20 and not int.from_bytes(raw[6:8], "big") & 0x3fff)
        proto, src, dst = raw[9], raw[12:16], raw[16:20]
        size = int.from_bytes(raw[2:4], "big")
    else:
        require(version == 6)
        offset, proto, src, dst = 40, raw[6], raw[8:24], raw[24:40]
        size = 40 + int.from_bytes(raw[4:6], "big")
    require(proto in (6, 17) and size <= len(raw))
    segment = raw[offset:size]
    sport, port, seq = struct.unpack_from("!HHI", segment)
    key = ("tcp" if proto == 6 else "udp", str(ipaddress.ip_address(src)), sport, str(ipaddress.ip_address(dst)), port)
    if proto == 17:
        require(len(segment) == int.from_bytes(segment[4:6], "big"))
        return key, 0, 0, segment[8:]
    begin = (segment[12] >> 4)*4
    require(20 <= begin <= len(segment))
    return key, seq, segment[13], segment[begin:]


class Stream:
    def __init__(self, seq, now):
        self.seq, self.start = (seq+1) % 2**32, now
        self.pieces = {}
        self.data = b""
        self.offset = 0

    def feed(self, seq, body):
        pos = (seq-self.seq) % 2**32
        require(pos + len(body) <= LIMIT and len(self.pieces) < 32)
        for i, part in self.pieces.items():
            left, right = max(i, pos), min(i+len(part), pos+len(body))
            if left < right:
                require(part[left-i:right-i] == body[left-pos:right-pos])
        if len(self.pieces.get(pos, b"")) < len(body):
            require(sum(map(len, self.pieces.values()))+len(body) <= LIMIT*2)
            self.pieces[pos] = body
        for i, part in sorted(self.pieces.items()):
            if i <= len(self.data) < i+len(part):
                self.data += part[len(self.data)-i:]


class Sensor:
    def __init__(self, ports, resolver, emit):
        self.ports, self.resolver, self.emit = ports, resolver, emit
        self.streams, self.queries = {}, {}

    def expire(self, now):
        for table in (self.streams, self.queries):
            for key, entry in list(table.items()):
                if now-(entry.start if isinstance(entry, Stream) else entry) > 5:
                    del table[key]

    def message(self, key, body, now):
        question, answers = dns(body)
        proto, src, sport, dst, port = key
        if answers is None and port == 53 and len(self.queries) < 1024:
            if (key, question) not in self.queries:
                self.queries[key, question] = now
                self.emit(["query", key, now, question])
        elif answers is not None and sport == 53:
            reverse = proto, dst, port, src, sport
            asked = self.queries.pop((reverse, question), None)
            if asked is not None and 0 <= now-asked <= 5 and answers:
                self.emit(["answer", reverse, now, question, answers[:32]])

    def read(self, raw, now):
        key, seq, flags, body = packet(raw)
        resolver = self.resolver and 53 in (key[2], key[4])
        if key[0] == "udp":
            if resolver:
                self.message(key, body, now)
            return
        if not resolver and key[4] not in self.ports:
            return
        if flags & 2:
            seq = (seq+1) % 2**32
            if key not in self.streams or self.streams[key].seq != seq:
                if len(self.streams) >= 128:
                    raise ValueError("stream budget")
                self.streams[key] = Stream(seq-1, now)
        stream = self.streams.get(key)
        if not stream or not body or now-stream.start > 5:
            return
        try:
            stream.feed(seq, body)
            if resolver:
                while len(stream.data)-stream.offset >= 2:
                    start = stream.offset+2
                    end = start+int.from_bytes(stream.data[start-2:start], "big")
                    if end > len(stream.data):
                        break
                    stream.offset = end
                    self.message(key, stream.data[start:end], now)
            elif result := hello(stream.data):
                self.emit(["tls", key, stream.start, *result])
                del self.streams[key]
        except ValueError:
            del self.streams[key]
            if not resolver:
                self.emit(["tls", key, stream.start, "malformed", ""])
            raise


def capture(ports, resolver, *, interface=0):
    # Compile a capture filter for SOCK_DGRAM (network-layer frames, no link header).
    class Program(c.Structure):
        _fields_ = [("length", c.c_uint), ("instructions", c.c_void_p)]

    class Filter(c.Structure):
        _fields_ = [("length", c.c_ushort), ("instructions", c.c_void_p)]

    expr = [f"tcp dst port {port}" for port in ports]
    if resolver:
        expr.append("port 53")
    lib = c.CDLL("libpcap.so.0.8")
    program = Program()
    require(lib.pcap_compile_nopcap(65535, 12, c.byref(program), " or ".join(expr).encode(), 1, -1) == 0)
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, 0)
    try:
        sock.setsockopt(socket.SOL_SOCKET, 26, bytes(Filter(program.length, program.instructions)))
        sock.setsockopt(socket.SOL_SOCKET, 44, 1)
    finally:
        lib.pcap_freecode(c.byref(program))
    # Bind to every interface after installing the locked filter.
    libc = c.CDLL(None)
    addr = struct.pack("=HHI12x", socket.AF_PACKET, socket.htons(3), interface)
    require(libc.bind(sock.fileno(), addr, len(addr)) == 0)
    header = (c.c_uint32*2)(0x20080522, 0)
    caps = (c.c_uint32*6)()
    require(libc.capset(header, caps) == 0 and libc.capget(header, caps) == 0 and not any(caps))
    sock.settimeout(0.5)
    return sock


def run():
    from .names import options

    require(os.getenv("LISTEN_PID") == str(os.getpid()) and os.getenv("LISTEN_FDS") == "1")
    with socket.socket(fileno=3) as listener:
        listener.settimeout(10)
        while True:
            peer, _ = listener.accept()
            if struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] == 0:
                break
            peer.close()
    with peer:
        peer.settimeout(2)
        opts = options({"flow_names": json.loads(peer.recv(512))})
        ports = opts["ports"] if opts.get("tls") else []
        resolver = opts.get("dns", False)
        require(ports or resolver)
        with capture(ports, resolver) as packets:
            peer.setblocking(False)
            lost = 0

            def emit(event):
                nonlocal lost
                try:
                    peer.send(json.dumps(event, separators=(",", ":")).encode())
                except BlockingIOError:
                    lost += 1

            sensor = Sensor(ports, resolver, emit)
            tick = 0
            while True:
                now = time.monotonic()
                if now >= tick:
                    sensor.expire(now)
                    _, drops = struct.unpack("II", packets.getsockopt(263, 6, 8))
                    emit(["health", lost+drops])
                    lost = 0
                    tick = now+1
                try:
                    raw, addr = packets.recvfrom(65535)
                    # Inbound is relevant only for DNS replies and resolver TCP setup.
                    if addr[2] == socket.PACKET_OUTGOING or resolver and packet(raw)[0][2] == 53:
                        sensor.read(raw, time.monotonic())
                except TimeoutError:
                    continue
                except (ValueError, IndexError, struct.error):
                    lost += 1


if __name__ == "__main__":
    try:
        run()
    except (OSError, ValueError, AttributeError, TypeError):
        raise SystemExit("Optional name sensor disconnected or unavailable") from None
