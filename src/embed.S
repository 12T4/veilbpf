/* Embedded BPF object blobs (assembled with cwd = build directory) */
	.section .rodata
	.balign 8

	.global veilbpf_modern_start
	.global veilbpf_modern_end
veilbpf_modern_start:
	.incbin "veilbpf_modern.bpf.o"
veilbpf_modern_end:

	.balign 8
	.global veilbpf_legacy_start
	.global veilbpf_legacy_end
veilbpf_legacy_start:
	.incbin "veilbpf_legacy.bpf.o"
veilbpf_legacy_end:

	.balign 8
	.global veilbpf_compat_start
	.global veilbpf_compat_end
veilbpf_compat_start:
	.incbin "veilbpf_compat.bpf.o"
veilbpf_compat_end:

	.balign 8
	.global veilbpf_lsm_start
	.global veilbpf_lsm_end
veilbpf_lsm_start:
	.incbin "veilbpf_lsm.bpf.o"
veilbpf_lsm_end:

	.section .note.GNU-stack,"",@progbits
