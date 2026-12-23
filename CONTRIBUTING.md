# Contributing to VeilBPF

Thanks for helping make VeilBPF a sustainable project! This project is for
**authorized** Linux kernel security research, red-team/blue-team exercises,
and defensive visibility testing. By contributing you agree that your
contribution is provided under the project license (GPL-2.0 + the NO CLAUDE
addendum in `NO_CLAUDE.md`).

## Development setup

```bash
# Debian/Ubuntu
sudo apt-get install -y clang gcc make libbpf-dev libelf-dev zlib1g-dev libzstd-dev

git clone https://github.com/12T4/veilbpf.git
cd veilbpf
make                 # build ./veilbpf (dynamic)
make clean && make STATIC=1   # optional static build
./veilbpf version
./veilbpf doctor
```

Runtime testing requires root and a disposable VM/test host. See
`docs/TESTING.md` for the integration test checklist and `docs/ARCHITECTURE.md`
for design details and historical pitfalls.

## Coding guidelines

- Keep user-space C in the style of the existing files (tabs, Linux kernel
  style, no external dependencies beyond libbpf/libelf/zlib).
- BPF code must remain compatible with the baseline in `Makefile`:
  - no unbounded loops, no `bpf_loop` (kernel < 5.17);
  - `compat` build (`NO_SUBPROG`) must contain **no bpf-to-bpf calls** and stay
    <= 4096 instructions per program;
  - all user/kernel memory reads go through `bpf_probe_read` helpers;
  - check return values of `bpf_map_lookup_elem` and bounds before variable
    length `bpf_probe_write_user`.
- If you add a map or program used by tail-call loop programs, make sure it
  survives daemon crash via bpffs pinning (see `docs/ARCHITECTURE.md`).
- Keep the read-path `/proc/net` header gate unless you provide an equivalent
  safety mechanism.
- Update `README.md`, `CHANGELOG.md`, and `docs/` when behavior or limits change.

## Pull request checklist

- [ ] `make` succeeds with no new warnings
- [ ] `make check` passes
- [ ] `compat` section sizes checked and under 4096 instructions
- [ ] Tested on at least one kernel >= 5.10 and, if touching BPF loops, the
      `compat` path (`--force-legacy`)
- [ ] Docs / CHANGELOG updated

## Commit messages

Use short imperative subjects, e.g.:

```
bpf: keep truncated read state for next kretprobe instance
daemon: detect zombie in stop
docs: document compat build limitations
```

## Reporting security issues

Please follow `SECURITY.md` (private GitHub Security Advisory preferred).
