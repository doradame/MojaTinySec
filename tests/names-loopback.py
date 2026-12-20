# SPDX-License-Identifier: MIT
"""Linux canary. The locked capture filter sees only a test port on loopback."""

import os
import socket
import ssl
import time
from pathlib import Path

from mojatinysec_egress import sensor


def check():
    port4 = socket.socket()
    port6 = socket.socket(socket.AF_INET6)
    with port4, port6:
        port4.bind(("127.0.0.1", 0))
        port6.bind(("::1", 0))
        ports = [server.getsockname()[1] for server in (port4, port6)]
        results = []
        parser = sensor.Sensor(ports, False, results.append)
        with sensor.capture(ports, False, interface=socket.if_nametoindex("lo")) as raw:
            status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
            assert all(int(status[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh"))
            for server in (port4, port6):
                server.listen()
                with socket.create_connection(server.getsockname()[:2], 2) as client:
                    peer, _ = server.accept()
                    with peer, ssl.create_default_context().wrap_socket(
                            client, server_hostname="synthetic.example", do_handshake_on_connect=False) as tls:
                        tls.setblocking(False)
                        try:
                            tls.do_handshake()
                        except ssl.SSLWantReadError:
                            pass
                        for _ in range(20):
                            data, source = raw.recvfrom(65535)
                            if source[2] == socket.PACKET_OUTGOING:
                                parser.read(data, time.monotonic())
                            if results:
                                break
                        assert len(results) == 1 and results.pop()[-2:] == ["visible", "synthetic.example"]
    print("IPv4 and IPv6 loopback ClientHello verified with empty capability sets")


if __name__ == "__main__":
    if os.geteuid() == 0:
        raise SystemExit("Run as a non-root test account with CAP_NET_RAW at startup")
    check()
