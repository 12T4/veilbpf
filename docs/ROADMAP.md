# Roadmap

VeilBPF 1.0 is the first consolidated release of the visibility-control tool.
The following items are welcome contributions, in rough priority order.

## Near term

- [x] Further reduce `run` executable traces (custom memfd name, argv scrub,
      hide `/proc/<pid>/exe` readlink when LSM is active). (v1.3)

- [ ] Add a privileged VM-based test harness (QEMU/KVM or GitHub self-hosted
      runner) that boots multiple kernels (4.19, 5.4, 5.10, 6.x) and runs the
      integration tests automatically.
- [ ] CI lint: `clang-tidy`/`cppcheck` for user-space code, BPF section size
      assertions for the `compat` build.
- [x] `make dist` / release workflow producing checksummed static binaries
      (`.github/workflows/release.yml`, triggered by `v*` tags).
- [ ] More granular statistics for compat build (count hidden lines without
      duplicating map-update code inside the unrolled loop).
- [ ] Unit tests for config parser and grub cmdline editing.

## Medium term

- [ ] Architecture portability: ARM64 support (`__arm64_sys_*` symbols,
      pt_regs layout, variant selection).
- [ ] Kernel 3.10–4.16 backends for legacy distros (would require per-version
      pt_regs/syscall wrappers or LKM/KPROBE fallback).
- [ ] Direct-path hiding without BPF LSM on older kernels (e.g., additional
      syscall hooks where verifier returns can be overridden).
- [ ] Path-scoped read filtering (only hide in `/proc/net/*` file descriptors)
      where BTF/CO-RE is available.
- [ ] Hide additional proc interfaces (`/proc/net/netlink`, `/proc/<pid>/fd`,
      `/proc/<pid>/cmdline`, cgroup/taskstats views) under explicit config.

## Longer term

- [ ] Config include/url and role-based profiles.
- [ ] `veilbpf install` packaging: .deb / .rpm, systemd unit hardening.
- [ ] Documentation translations (English/Chinese).

## Non-goals

- Bypassing kernel-level integrity verification, lockdown, or Secure Boot.
- Hiding BPF objects from root with `bpftool`/forensic tooling.
- Supporting unauthorized or non-consensual use; see `SECURITY.md`.
