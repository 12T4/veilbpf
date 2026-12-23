# VeilBPF Architecture

VeilBPF is a single-binary eBPF visibility-control daemon for authorized Linux
x86_64 red-team/blue-team exercises. It hides selected processes, files, and
network sockets from common inspection tools and keeps hiding in place across
daemon crashes.

## Components

```
veilbpf/
├── bpf/veilbpf.bpf.c       generic hiding programs (getdents/read/netlink/cgroup/conntrack)
├── bpf/veilbpf_lsm.bpf.c   optional BPF LSM companion (direct-path hiding)
├── src/loader.c            libbpf loader, variant selection, attach/pin, hot reload
├── src/daemon.c            /proc process resolution, signalfd loop, stop/status
├── src/install.c           systemd, grub lsm=, doctor, install/uninstall
├── src/config.c            key=value config parser and template
└── src/main.c              CLI entry point
```

## Hooking layers

| Layer | Hook | Mechanism |
|-------|------|-----------|
| Process listing | `kprobe/kretprobe __x64_sys_getdents64` | merge a hidden dirent's `d_reclen` into the previous visible record so the entry disappears from the buffer returned to user space |
| Direct `/proc/<pid>` | `lsm/file_open`, `lsm/inode_getattr` | parse `/proc/<digits>[/...]` from `bpf_d_path`, return `-ENOENT` for hidden PIDs; paths are recognized via `PROC_SUPER_MAGIC` plus a component scan so proc bind mounts/aliases work |
| File listing | `getdents64` loop | hash basename with `h = h*131 + c` (48 bytes; 16 bytes in compat build) and look it up in the `names` map |
| Direct hidden files | `lsm/file_open`, `lsm/inode_getattr` | basename hash lookup, return `-ENOENT` |
| `/proc/net/{tcp,tcp6,udp,udp6}` | `kprobe/kretprobe __x64_sys_read` | scan the user buffer after read(2) returns; blank whole lines matching `:<PORT> ` (4 uppercase hex + space) |
| `ss` / sock_diag | `kprobe/kretprobe __x64_sys_recvfrom`, `__x64_sys_recvmsg` and `__x64_sys_recvmmsg` | walk netlink messages, zero `inet_diag_msg.idiag_family` for matching ports so iproute2 drops them; `recvmmsg` uses the `veilbpf_mm_loop` state machine to scan all `mmsghdr` buffers and every `nlmsghdr` in each |
| `cgroup.procs` / `cgroup.threads` | `open`/`openat` fd classification + `read` extra kretprobe `veilbpf_cg_loop` | blank decimal PID lines listed in `hidden_pids`, preserving `\n` |
| `nf_conntrack` / `ip_conntrack` | same fd classification + `veilbpf_ct_loop` | blank lines whose `sport=`/`dport=` matches a hidden port (`ports_dec` map), preserving `\n` |
| Direct process probing | `lsm/task_kill`, `lsm/ptrace_access_check` | return `-EPERM` for hidden PIDs (`task_kill` only blocks `sig == 0`; real signals are allowed) |

## Tail-call state machines and kernel variants

Kernel BPF programs must not contain unbounded loops on the supported baseline
(no `bpf_loop` before 5.17, no verifier bounded loops before 5.3). VeilBPF
therefore uses `BPF_PROG_ARRAY` tail calls: each loop program processes a
compile-time number of records/bytes (`GD_CHUNK`, `RD_CHUNK`, `NL_CHUNK`),
increments a `rounds` counter and tail-calls itself until `MAX_ROUNDS`.

Three embedded variants are built from the same source:

- `full` (kernel >= 5.10): parser helpers are BPF-to-BPF subprograms (`noinline`),
  large chunks (`GD=256`, `RD=1024`, `NL=512`). One chain covers ~7680 dirents,
  ~30 KB of text, or ~15360 netlink messages.
- `compact` (>= 5.10 fallback): same structure with small chunks (`48/128/64`)
  and one extra read kretprobe.
- Additional tail-call loop programs: `PROG_CG` (`veilbpf_cg_loop`),
  `PROG_CT` (`veilbpf_ct_loop`) and `PROG_MM` (`veilbpf_mm_loop` for
  `recvmmsg`); on `compat` they use small chunks (24 / 16 / 12) so the fully
  inlined programs stay below 4096 instructions, while `full` uses `RD_CHUNK`.
- `compat` (4.17 .. 5.9): before 5.10 the verifier rejects
  `tail_calls are not allowed in programs with bpf-to-bpf calls`; this variant
  is fully inlined (`NO_SUBPROG`), hashes only the first 16 bytes of names
  (`NAME_HASH_CHUNKS=1`), and stays under the legacy 4096-instruction limit.

On load, VeilBPF picks `compat` for kernels below 5.10 and otherwise tries
`full`, falling back to `compact` and then `compat` if the verifier rejects a
variant.

## Multiple kretprobe instances

Stock tail-call chains are limited (~32 calls per program invocation). To get
more coverage on the compact/compat builds, VeilBPF attaches several kretprobe
instances to the same function (`__x64_sys_read`, `__x64_sys_getdents64`):

- The first instance saves the syscall arguments/return value and creates a
  per-task state entry (`rd_state`/`gd_state`).
- When a chain hits `MAX_ROUNDS` it leaves the state in place; the next
  kretprobe instance resets `rounds` to zero and resumes scanning from the
  saved offset.
- When the scan finishes (`stop`) it deletes the state; the kprobe entry
  deletes any stale state left by a truncated previous call.

## Read-path gating

Hiding lines in `/proc/net/tcp` by scanning every `read()` buffer would rewrite
arbitrary files containing `:XXXX ` text. VeilBPF therefore only scans a buffer
when it is one of:

1. the first read of a `/proc/net/{tcp,tcp6,udp,udp6}` table: return length
   >= 18 and the first 18 bytes equal `"  sl  local_address"`;
2. a continuation read on the same task and file descriptor, tracked in the
   `rd_open` map (cleared on read returning 0/error).

Everything else is left untouched.

## cgroup / conntrack fd tracking

Content filtering for `cgroup.procs`, `cgroup.threads` and the conntrack proc
files is path-aware: `kp_open`/`kp_openat` classify the user path (full
basename match for the four target names) and store a pending type keyed by
task; `kr_open`/`kr_openat` store `{tgid, fd} -> type` in `fd_types` after the
syscall returns. The extra `__x64_sys_read` kprobe (`kp_read_extra`) looks up
the fd type and saves `{buf, count, fd, type}`; its kretprobe sets up the
`cg_state_map`/`ct_state_map` entry and tail-calls `PROG_CG`/`PROG_CT`.
Unrelated reads delete stale entries. Hidden lines are replaced with spaces
up to (but not including) the newline, so tools that count lines still see
the same number of lines. The conntrack text interface only exists when the
kernel has `CONFIG_NF_CONNTRACK_PROCFS`; the parser is otherwise exercised
with synthetic files.

## Daemon and persistence

- The daemon resolves `hide_comm`/`hide_children` by scanning `/proc` every
  500 ms, and stores resulting PIDs in `hidden_pids` maps (main + LSM).
- `cfg[2]` stores the daemon's own tgid; all filters bypass it so the daemon
  can still scan `/proc`, read its config, and report status.
- `hide_self` adds the daemon PID to the hidden process set.
- `SIGHUP` re-reads the config and diffs name hashes, port keys and PID maps.

### bpffs pinning pitfall

Pinning only the attached links is not sufficient for crash survival. The
kernel clears `BPF_MAP_TYPE_PROG_ARRAY` entries when the map's last user-space
reference disappears, which unloads the tail-call loop programs (while pinned
kprobe/LSM hooks stay alive, causing confusing partial hiding). VeilBPF
therefore pins the `progs` map itself (`/sys/fs/bpf/veilbpf/progs`) together
with the links and stats map. On restart, stale pins are unlinked before
loading a fresh object.

## LSM companion and boot parameters

The LSM object (`bpf/veilbpf_lsm.bpf.c`) uses `bpf_d_path()` and CO-RE from
`bpf/vmlinux.h`. It is loaded only when kernel BTF exists and `bpf` is in
`/sys/kernel/security/lsm`. `veilbpf lsm-enable` reads the active LSM list,
appends `bpf` (preserving distribution-specific order), edits
`/etc/default/grub` (backing it up first), and runs `update-grub` or
`grub2-mkconfig` with the right output path for common distributions.

## Low-trace parameterized mode (`veilbpf run`)

`run` builds a `veilbpf_config` directly from command-line options and calls
the shared daemon loop with `conf_path = NULL`. It never reads or writes a
config file, never touches systemd or grub, and defaults `pin = 0` so no
objects are left in bpffs unless `--pin` is given.

Low-footprint stages, in order:

1. `--ephemeral`: copy `/proc/self/exe` into `memfd_create("libc.so.6", ...)`
   and `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` with
   `VEILBPF_MEMFD_CHILD=1`. The same PID re-runs `cmd_run`; the process image
   is now an anonymous memfd. If `--self-delete` is also set, the original
   resolved executable path is passed through `VEILBPF_SELF_DELETE`.
2. `-d/--background`: `pipe()` + `fork()`; the child `setsid()`s and keeps the
   pipe write end, the parent blocks until the child writes `'1'` after the
   loader, PID resolution and pidfile/self-delete steps are complete. Stdio of
   the child is redirected to `/dev/null` only after that notification.
3. `--comm-alias` (default `kworker/0:1`) applies `PR_SET_NAME` before the
   daemon signals readiness; `--no-comm-alias` keeps the real comm.
4. `--scrub-args` (default on) zeroes every argv string after the handshake so
   `/proc/self/cmdline` contains only NUL bytes; `--no-scrub-args` disables it.
5. `daemon_run()` shares the normal signal loop (SIGHUP/SIGTERM/SIGINT). In
   `run` mode SIGHUP is ignored because there is no config path to reload.

`daemon_run()` takes a `daemon_opts` struct (`conf_path`, `pidfile`,
`self_delete`, `notify_fd`, `detach_io`, `quiet`, `low_trace`) so config-file
mode and run mode share all loader/daemon cleanup paths.

## Kernel-level stealth (v1.2)

`stealth` is enabled by default. It closes the gaps left by the
visibility-only design while staying entirely in eBPF (no kernel module):

1. **Own BPF object enumeration** — loader records the IDs of every loaded
   program, map, link and BTF object into `hid_ids` (`key = type<<32 | id`).
   kprobe/kretprobe hooks on `__x64_sys_bpf` rewrite user-space
   `union bpf_attr`:
   - `GET_NEXT_ID`: if the returned id is in `hid_ids`, `attr->next_id` is
     incremented in user memory so the caller skips it;
   - `GET_FD_BY_ID`: if the requested id is in `hid_ids`, the input id is
     zeroed before the kernel copies `bpf_attr`, yielding `-ENOENT`;
   - `BPF_OBJ_GET`: paths matching the pin-directory prefix (or using
     `BPF_F_PATH_FD`) are rejected.
   The daemon's tgid (`cfg[2]`) bypasses all filtering.
2. **Pin directory** — the loader writes `pin_dir` into a `pinpath` map in
   both the main and LSM objects. LSM `file_open`/`inode_getattr` return
   `-ENOENT` for that path prefix; the main object's getdents name map gets
   the pin directory basename so `/sys/fs/bpf` listings hide it.
3. **proc magic-link readlink** — `vfs_readlink()` calls
   `inode->i_op->readlink()` directly and does not invoke the LSM
   `inode_readlink` hook for proc pid links (`fs/namei.c` comment: "Does not
   call security hook"). kprobe/kretprobe hooks on `readlink`/`readlinkat`
   parse `/proc/<digits>[/...]` from user memory, look up `hidden_pids`, and
   overwrite the returned user buffer with a benign path at syscall return.

All stealth hooks are ordinary kprobe/kretprobe programs in the same embedded
variants, so the `compat` build remains <4096 instructions per program and
pin/cleanup/`kill -9` semantics match the rest of the loader. `stealth` is a
startup option (changing it via SIGHUP does not attach/detach hooks).

