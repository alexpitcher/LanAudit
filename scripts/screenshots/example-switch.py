#!/usr/bin/env python3
"""A scripted stand-in for a switch's console port, for the README picture.

Creates a pseudo-terminal, links it at the path given (for example /dev/ttyUSB0) and answers
like an AOS-CX prompt. The text is the repository's own fingerprint test sample; nothing here
was captured from a real switch.
"""
import os, sys, tty

link = sys.argv[1]
if os.path.lexists(link):
    sys.exit(f"{link} already exists")
master, slave = os.openpty()
tty.setraw(slave)
os.symlink(os.ttyname(slave), link)
line, greeted = b"", False
try:
    while True:
        for byte in os.read(master, 256):
            if byte not in b"\r\n":
                line += bytes([byte])
                continue
            out = b""
            if not greeted:
                out, greeted = b"\r\nArubaOS-CX 10.07\r\n", True
            if line.strip() == b"show version":
                out += b"\r\nArubaOS-CX 10.07.0010\r\nPlatform : Aruba 8320 Switch Series"
            line = b""
            os.write(master, out + b"\r\nexample-switch# ")
finally:
    os.unlink(link)
