# Changelog

All notable changes to VeilBPF are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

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
