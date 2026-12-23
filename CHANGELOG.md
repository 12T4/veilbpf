# Changelog

All notable changes to VeilBPF are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.2.0] - 2026-12-23

### Added

- Kernel-level stealth mode (`stealth`, default on; `--no-stealth` /
  `stealth = no` to disable):
  - kprobe/kretprobe `__x64_sys_bpf` filter hides VeilBPF program/map/link/BTF
    IDs from `bpftool` and `bpf(2)` enumeration (`GET_NEXT_ID`,
    `GET_FD_BY_ID`) and blocks `BPF_OBJ_GET` on the hidden pin directory;
  - LSM `pinpath` map + getdents auto-name hide `/sys/fs/bpf/veilbpf` and its
    contents from direct open/stat/listing;
  - kprobe/kretprobe `__x64_sys_readlink`/`__x64_sys_readlinkat` mask readlink
    results for hidden `/proc/<pid>/...` entries (proc magic-link readlink
    bypasses the LSM `inode_readlink` hook in the kernel).
- Stealth hooks pinned with the other links when `--pin`/`pin = yes`, survive
  `kill -9`, and are cleaned by `stop`.
- `veilbpf status` recognizes the new probe pin names.

### Changed

- `config` default adds `stealth = yes`; `veilbpf.conf.example` documents it.
- Version bumped to 1.2.0.

## [1.1.0] - 2026-12-23

### Added

- `veilbpf run` (alias `quick`): parameterized low-trace mode driven entirely
  by command-line options (`--comm`, `--pid`, `--name`, `--port`,
  `--children/--no-children`, `--hide-self/--no-hide-self`,
  `--pin/--no-pin`, `--no-lsm`, `--force-legacy`).
- Low-trace defaults for `run`: no config file, no systemd/grub changes, no
  log files, and bpffs pinning off unless `--pin` is passed.
- `-d/--background` startup with startup-success pipe handshake and PID
  reporting.
- `--ephemeral`: re-exec from an anonymous `memfd` (`memfd_create` +
  `execveat(AT_EMPTY_PATH)`), so the running process has no on-disk exe path.
- `--self-delete`: unlink the on-disk executable after hiding is active.
- `--pidfile PATH` / `--no-pidfile`, and matching `--pidfile` support on
  `stop` and `status`.
- `--quiet` and `--pin-dir` options for `run`.
- `release.yml` workflow: on `v*` tags, build the static binary and publish a
  GitHub release with `veilbpf-linux-amd64-static` and `SHA256SUMS`.

### Changed

- Daemon core refactored to support both config-file mode and in-memory
  parameterized config; `SIGHUP` reloads are ignored in `run` mode.
- Version bumped to 1.1.0.

## [1.0.0] - 2026-12-23

Initial public release (renamed from the internal `hideme` prototype).

### Added

- Unified eBPF visibility daemon for x86_64 Linux 4.17+ (`veilbpf`).
- Process hiding via `getdents64` dirent merging; `hide_pid`, `hide_comm`
  auto-resolution, `hide_children`, `hide_self`.
- Optional BPF LSM companion for direct `/proc/<pid>` and hidden-file
  `open`/`stat` hiding (`-ENOENT`).
- `/proc/net/{tcp,tcp6,udp,udp6}` text line hiding via read(2) return buffer
  scanning, with `/proc/net` header gating and continuation-fd tracking.
- `ss`/sock_diag hiding via `recvfrom`/`recvmsg` hooks (zeroing
  `idiag_family`).
- Three embedded BPF variants (`full`, `compact`, `compat`) selected by kernel
  version; automatic fallback on verifier rejection.
- Multiple kretprobe instances with shared state hand-off to extend scan
  coverage on old kernels (`compat`: 4 read + 3 getdents probes).
- Crash-surviving bpffs pinning (links + `progs` map + stats) and stale-pin
  cleanup on restart/stop.
- Config hot reload via `SIGHUP`.
- CLI: `daemon`, `stop`, `status`, `doctor`, `install`, `uninstall`,
  `lsm-enable`, `lsm-disable`, `version`, `help`.
- systemd service installation, distro-aware grub `lsm=...,bpf` editing with
  backup/restore.
- Static build support (`make STATIC=1`, libzstd linkage).
- Test fixtures (`tests/`), architecture/roadmap docs, GitHub CI workflow,
  issue/PR templates, `make check`, CONTRIBUTING/SECURITY policies.
- License: GNU GPL v2.0 plus NO CLAUDE exclusion addendum adapted from
  the-shop/mitnc (see `LICENSE` and `NO_CLAUDE.md`).

### Fixed/highlights during development

- Pinning `progs` map is required for tail-call loop programs to survive
  daemon `SIGKILL` (kernel clears prog_array entries when user refs drop).
- Read hook restricted to `/proc/net` header/continuation to avoid corrupting
  arbitrary files containing `:PORT ` text.
- `stop` detects unreaped zombie daemons instead of waiting 5 seconds.
- `lsm-enable` idempotent when `bpf` LSM is already active.
