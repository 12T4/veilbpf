#!/usr/bin/env python3
# Generate a mock /proc/net/tcp-like file with the hidden-port line at a given offset.
import sys

path = sys.argv[1]
offset = int(sys.argv[2])
pad = ("  123: 0100007F:9999 00000000:0000 0A 00000000:00000000 00:00000000 "
       "00000000  0 0 1" + " " * 60 + "\n")
hidden = ("   0: 0100007F:115C 00000000:0000 0A 00000000:00000000 00:00000000 "
          "00000000  0 0 12345\n")
header = ("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
          "retrnsmt   uid  timeout inode\n")
with open(path, "w") as f:
    f.write(header)
    while f.tell() < offset:
        f.write(pad)
    at = f.tell()
    f.write(hidden)
    f.write(pad * 10)
print("hidden line offset", at, "size", __import__("os").path.getsize(path))
