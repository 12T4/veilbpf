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
readlink /proc/$PID/exe          # /memfd:veilbpf (deleted)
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

Also test:

- `./veilbpf daemon ... --force-legacy` (compat build, 4.17–5.9 path)
- `./veilbpf run --comm agent_sim --no-lsm -d` (LSM fallback)
- `./veilbpf daemon ... --no-lsm` (LSM fallback)
- `SIGHUP` config reload (add/remove `hide_name`)
- `./veilbpf install --config tests/test.conf`, `systemctl restart veilbpf`,
  `./veilbpf uninstall --purge`

## Regression checks for contributors

- Keep `compat` program sizes under 4096 instructions (check with
  `objdump -h build/veilbpf_compat.bpf.o` after `make`).
- Do not add BPF-to-BPF calls to the `NO_SUBPROG` build.
- Every new map used by loop programs must remain reachable from pinned
  programs/maps (or be pinned) for crash survival.
- Do not remove the `/proc/net` header gate in the read hook without replacing
  it with an equivalent safety check.
