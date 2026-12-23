# Testing

## Build checks (CI)

```bash
make                 # dynamic build
./veilbpf version
./veilbpf help
./veilbpf doctor
make clean && make STATIC=1   # static build, requires libzstd-dev
./veilbpf version
```

`make check` runs the basic CLI smoke checks on a built binary.

## Privileged integration test (disposable VM / authorized lab)

Requirements:

- Linux x86_64, root, kernel >= 4.17 (tested on Ubuntu 24.04, 6.8)
- BPF LSM enabled (`CONFIG_BPF_LSM=y`, `lsm=...,bpf` in kernel cmdline,
  `/sys/kernel/btf/vmlinux` present) for direct-path checks
- `bpftool`, `strace`, `ss`, `python3`

Fixtures are in `tests/`:

- `agent_sim.py` — sets `comm=agent_sim`, listens on `0.0.0.0:4444`, spawns a
  `sleep 1000` child, writes `/tmp/agent_sim.pids`.
- `test.conf` — hides `agent_sim` and its children/self, `secret.txt`, port
  `4444`.
- `plain_pattern.txt` — a non-proc file containing `:115C ` (must NOT be
  redacted).
- `gen_big.py` — generates a mock `/proc/net/tcp` table with a hidden-port
  line at a requested offset (verifies read coverage and multi-instance
  continuation).

Sketch of the manual test:

```bash
cd /path/to/veilbpf
mkdir -p testdir && printf 'TOP SECRET\n' > testdir/secret.txt
printf 'hello\n' > testdir/public.txt
nohup python3 tests/agent_sim.py >/tmp/agent_sim.log 2>&1 &
sleep 1
P=$(cut -d' ' -f1 /tmp/agent_sim.pids)

rm -rf /sys/fs/bpf/veilbpf /run/veilbpf.pid
nohup ./veilbpf daemon -c tests/test.conf -v >/tmp/veilbpf.log 2>&1 &
# wait for /run/veilbpf.pid

# process/file/network hiding
ls /proc | grep -x "$P" || echo "pid hidden in readdir"
ls testdir                         # only public.txt
cat testdir/secret.txt             # ENOENT when LSM active
grep -c 115C /proc/net/tcp         # 0
ss -tln | grep -c 4444             # 0

# read gating and coverage
python3 tests/gen_big.py tests/big_tcp.txt 3000
cat tests/big_tcp.txt | grep -c 115C   # 0
grep -c 115C tests/plain_pattern.txt   # 2 (unchanged)

# crash survival
kill -9 $(cat /run/veilbpf.pid); sleep 0.5
grep -c 115C /proc/net/tcp            # still 0
ls testdir                            # still only public.txt

# cleanup
./veilbpf stop
ls /sys/fs/bpf/veilbpf 2>&1           # missing
```

Low-trace parameterized mode:

```bash
# background with defaults (no pins, pidfile /run/veilbpf.pid)
./veilbpf run --comm agent_sim --port 4444 --name secret.txt --background
./veilbpf status
./veilbpf stop

# memfd + self-delete + no pidfile
cp veilbpf /tmp/veilbpf_test
OUT=$(/tmp/veilbpf_test run --comm agent_sim --port 4444 --name secret.txt \
      --ephemeral --self-delete --no-pidfile --background)
test ! -e /tmp/veilbpf_test
PID=$(echo "$OUT" | sed -n 's/.*pid \([0-9]*\).*/\1/p')
readlink /proc/$PID/exe          # /memfd:libc.so.6 (deleted)
cat /proc/$PID/comm              # kworker/0:1
tr '\0' ' ' < /proc/$PID/cmdline  # empty (argv scrubbed)
ls /proc | grep -qx "$PID" || echo "hidden"
kill -TERM "$PID"

# crash-survival opt-in and custom pidfile
./veilbpf run --comm agent_sim --port 4444 --pin --pidfile /run/t.pid -d
kill -9 $(cat /run/t.pid)
# hiding must still work; then:
./veilbpf stop --pidfile /run/t.pid
```

Kernel-level stealth checks (`stealth` default on in v1.2+):

```bash
BP=$(bpftool prog show | grep -c '^[0-9]')
BM=$(bpftool map show | grep -c '^[0-9]')
BL=$(bpftool link show | grep -c '^[0-9]')
./veilbpf run --comm agent_sim --port 4444 --name secret.txt --pin -d
# counts must equal the baseline (our objects are filtered out)
test "$(bpftool prog show | grep -c '^[0-9]')" -eq "$BP"
test "$(bpftool map show | grep -c '^[0-9]')" -eq "$BM"
test "$(bpftool link show | grep -c '^[0-9]')" -eq "$BL"
# pin dir hidden from listings and direct access
test -z "$(ls -A /sys/fs/bpf)"
ls /sys/fs/bpf/veilbpf 2>&1 | grep -q 'No such file'
bpftool map show pinned /sys/fs/bpf/veilbpf/stats 2>&1 | grep -qv 'name stats'
# readlink masked for hidden proc pids
readlink /proc/$(cut -d' ' -f1 /tmp/agent_sim.pids)/exe   # benign fake path
readlink /proc/$(cat /run/veilbpf.pid)/exe               # benign fake path
# opt-out restores visibility
./veilbpf stop
./veilbpf run --comm agent_sim --port 4444 --name secret.txt --no-stealth -d
# bpftool counts now include ~19 progs / ~27 maps / ~11 links
./veilbpf stop
```

v1.3 checks (anti-probing, cgroup/conntrack, recvmmsg, low-trace):

```bash
# (1) LSM task_kill / ptrace: hidden pid exists but probes are denied
kill -0 <hidden_pid> 2>&1          # Operation not permitted (rc=1), never hangs
python3 -c '...'                   # ptrace attach -> -1 errno 1 (EPERM)
kill -TERM <hidden_pid>            # real signals still work

# (2) cgroup.procs / cgroup.threads and conntrack text
CG=$(awk -F: '$1=="0"{print $3}' /proc/self/cgroup)
python3 -c 'import sys; d=open(sys.argv[1],"rb").read().splitlines(); print(len(d), sum(bool(x.strip()) for x in d))' \
  /sys/fs/cgroup$CG/cgroup.procs   # hidden pid lines blank, newline count preserved
# synthetic conntrack file (kernel may lack CONFIG_NF_CONNTRACK_PROCFS)
printf 'tcp 6 431999 ESTABLISHED src=1.2.3.4 dst=5.6.7.8 sport=4444 dport=12345\n' > /tmp/nf_conntrack
cat /tmp/nf_conntrack              # line blanked when 4444 hidden, newline kept

# (4) stealth: BPF_OBJ_GET_INFO_BY_FD output is zeroed for hidden objects
#     (requires an fd to a hidden object, e.g. leaked from the daemon)

# (5) recvmmsg sock_diag: multiple inet_diag_msg records in one message; only
#     entries matching a hidden port get idiag_family = 0, ss drops them.
ss -lunp | grep -c ':4444'         # 0 while hidden
/tmp/rmtest diag                   # family zeroed for matching entry only

# (6) low-trace
./veilbpf run --pid <pid> --no-lsm --no-comm-alias --no-scrub-args -d -q
#   comm = veilbpf, cmdline intact; default shows kworker/0:1 and NUL cmdline
./veilbpf run --pid <pid> --ephemeral --self-delete -d -q
#   /proc/<daemon>/exe -> /memfd:libc.so.6 (deleted), binary unlinked
```

Also test:

- `./veilbpf daemon ... --force-legacy` (compat build, 4.17–5.9 path)
- `./veilbpf run --comm agent_sim --no-lsm -d` (LSM fallback)
- `./veilbpf daemon ... --no-lsm` (LSM fallback)
- `SIGHUP` config reload (add/remove `hide_name`)
- `./veilbpf install --config tests/test.conf`, `systemctl restart veilbpf`,
  `./veilbpf uninstall --purge`

## Regression checks for contributors

- Keep `compat` program sizes under 4096 instructions (check with
  `make check` or `objdump -h build/veilbpf_compat.bpf.o`; the list includes
  the cgroup/conntrack loops, `veilbpf_mm_loop`, open/openat, recvmmsg and
  readextra probes).
- Do not add BPF-to-BPF calls to the `NO_SUBPROG` build.
- Every new map used by loop programs must remain reachable from pinned
  programs/maps (or be pinned) for crash survival.
- Do not remove the `/proc/net` header gate in the read hook without replacing
  it with an equivalent safety check.
