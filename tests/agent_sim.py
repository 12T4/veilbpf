#!/usr/bin/env python3
# Test fixture: process whose comm can be matched by hide_comm.
import ctypes, os, socket, subprocess, time

libc = ctypes.CDLL(None)
libc.prctl(15, b"agent_sim", 0, 0, 0)  # PR_SET_NAME

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 4444))
s.listen(5)

child = subprocess.Popen(["sleep", "1000"])
with open("/tmp/agent_sim.pids", "w") as f:
    f.write("%d %d\n" % (os.getpid(), child.pid))
while True:
    time.sleep(60)
