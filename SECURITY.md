# Security Policy and Authorized Use

VeilBPF is a Linux eBPF visibility-control daemon intended **only** for
authorized security testing, red-team/blue-team exercises, and defensive
research on systems you own or have explicit written permission to test.

## Authorized use

- Use only on isolated labs, owned machines, or assets covered by a signed
  engagement/authorization.
- Do not use VeilBPF to conceal unauthorized access, evade law enforcement,
  or target third-party systems.
- Modifying grub kernel command line (`veilbpf lsm-enable`) can affect boot;
  always have out-of-band console access and keep the automatic backup
  (`/etc/default/grub.veilbpf.bak`).

## Supported versions

Security fixes are applied to the latest `main` and the latest tagged release.

## Reporting a vulnerability

Please **do not** open a public issue for security-sensitive bugs (for example
privilege-boundary issues, kernel crashes in BPF programs, or unintended file
corruption by the read hook). Instead:

1. Use GitHub **Security → Advisories → Report a vulnerability** on this
   repository (private to maintainers), or
2. Contact the maintainer listed in `README.md`/repository profile.

Include kernel version, distribution, reproduction steps, and whether the
`full` or `compat` variant was used.

## Scope

Out of scope:

- Root users with `bpftool`/debugfs being able to inspect BPF objects
  (documented limitation, not a vulnerability).
- Kernel lockdown/Secure Boot blocking BPF loading (expected behavior).
- Denial of service caused by intentionally running the tool against an
  unsupported kernel or misconfigured `lsm=` command line.

See `README.md` section 6 for the full list of known limitations.
