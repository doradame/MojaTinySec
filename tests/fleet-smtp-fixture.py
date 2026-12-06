#!/usr/bin/env python3
"""Capture one authenticated Authelia notification in its test network namespace."""

import base64
import binascii
import hmac
import os
from pathlib import Path
import socket
import ssl


ROOT = Path("/smtp")
SENDER = b"fleet-verify@example.test"
RECIPIENT = b"fixture@example.test"
MAX_MESSAGE = 128 * 1024


def receive(client, password):
    with client.makefile("rb") as stream:
        client.sendall(b"220 localhost ESMTP fixture\r\n")
        authenticated = sender = recipient = False
        while line := stream.readline(2048):
            command, _, data = line.strip().partition(b" ")
            command = command.upper()
            if command == b"EHLO":
                reply = b"250-localhost\r\n250 AUTH PLAIN"
            elif command == b"AUTH" and data.upper().startswith(b"PLAIN"):
                _, _, encoded = data.partition(b" ")
                if not encoded:
                    client.sendall(b"334 \r\n")
                    encoded = stream.readline(2048).strip()
                try:
                    credentials = base64.b64decode(encoded, validate=True).split(b"\0")
                except binascii.Error:
                    credentials = []
                authenticated = (len(credentials) == 3 and credentials[1] == b"resend"
                                 and hmac.compare_digest(credentials[2], password))
                reply = b"235 Authentication successful" if authenticated else b"535 Authentication failed"
            elif command == b"RSET":
                sender = recipient = False
                reply = b"250 Reset"
            elif command == b"MAIL" and authenticated and data.lower() == b"from:<" + SENDER + b">":
                sender, recipient = True, False
                reply = b"250 Sender accepted"
            elif command == b"RCPT" and sender and data.lower() == b"to:<" + RECIPIENT + b">":
                recipient = True
                reply = b"250 Recipient accepted"
            elif command == b"DATA" and recipient:
                client.sendall(b"354 End data with a dot on its own line\r\n")
                message = bytearray()
                while len(message) < MAX_MESSAGE and (part := stream.readline(MAX_MESSAGE - len(message) + 1)):
                    if part == b".\r\n":
                        temporary = ROOT / "pending.eml"
                        temporary.write_bytes(message)
                        temporary.replace(ROOT / "received.eml")
                        break
                    message.extend(part[1:] if part.startswith(b"..") else part)
                else:
                    return
                reply = b"250 Message accepted"
            elif command == b"QUIT":
                client.sendall(b"221 Closing connection\r\n")
                return
            else:
                reply = b"550 Unexpected command, sender, or recipient"
            client.sendall(reply + b"\r\n")


if __name__ == "__main__":
    os.umask(0o077)
    password = (ROOT / "password").read_bytes().strip()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(ROOT / "cert.pem", ROOT / "key.pem")
    with socket.create_server(("127.0.0.1", 8465)) as server:
        (ROOT / "ready").touch()
        while True:
            connection, _ = server.accept()
            with connection:
                connection.settimeout(5)
                try:
                    with context.wrap_socket(connection, server_side=True) as client:
                        receive(client, password)
                except (ssl.SSLError, ConnectionError, TimeoutError):
                    continue
