# veilbpf - visibility control daemon
#
# Requires: clang (BPF target), gcc, make, libbpf-dev, libelf-dev, zlib1g-dev
#           libzstd-dev for STATIC=1
#           (bpftool is only needed to regenerate bpf/vmlinux.h)
#
# Targets:
#   make              build ./veilbpf (dynamic libbpf)
#   make STATIC=1     build ./veilbpf with static libbpf/elf/z when available
#   make check        build and run CLI smoke checks + compat size gate
#   make clean
#   make regen-vmlinux  regenerate bpf/vmlinux.h from the running kernel BTF

CLANG      ?= clang
CC         ?= gcc
STATIC     ?= 0

BUILD      := build
BPF_DIR    := bpf
VMLINUX    := $(BPF_DIR)/vmlinux.h

BPF_CFLAGS := -target bpf -O2 -g -Wall -I/usr/include/x86_64-linux-gnu
# chunk sizes (compile-time unrolled tail-call state machines):
#   full    - subprogram helpers, large chunks (kernel >= 5.10)
#   compact - subprogram helpers, small chunks, fallback if full is rejected
#   compat  - every helper inlined, no bpf-to-bpf calls (kernel 4.17 .. 5.9,
#             where tail calls may not be mixed with bpf-to-bpf calls).
#             Hashes only the first 16 bytes of hidden file names.
# All three stay under the legacy 4096-instruction program limit, so no
# bounded-loop verifier support is required.
MODERN_CHUNKS := -DGD_CHUNK=256 -DRD_CHUNK=1024 -DNL_CHUNK=512
LEGACY_CHUNKS := -DGD_CHUNK=48 -DRD_CHUNK=128 -DNL_CHUNK=64
COMPAT_CHUNKS := -DNO_SUBPROG -DNAME_HASH_CHUNKS=1 -DGD_CHUNK=12 -DRD_CHUNK=44 -DNL_CHUNK=36

SRV_SRCS := src/main.c src/config.c src/loader.c src/daemon.c src/install.c
SRV_OBJS := $(patsubst src/%.c,$(BUILD)/%.o,$(SRV_SRCS))

LDLIBS := -lbpf -lelf -lz
ifeq ($(STATIC),1)
LDFLAGS += -static
# static libelf may reference zstd for compressed ELF sections
LDLIBS += -lzstd
endif

.PHONY: all clean regen-vmlinux check

all: veilbpf
check: veilbpf
	@./veilbpf version
	@./veilbpf help >/dev/null
	@./veilbpf run --help >/dev/null
	@./veilbpf doctor
	@for sec in kprobe/veilbpf_gd_loop kprobe/veilbpf_rd_loop kprobe/veilbpf_nl_loop \
		kprobe/veilbpf_cg_loop kprobe/veilbpf_ct_loop kprobe/veilbpf_mm_loop \
		kprobe/__x64_sys_bpf kretprobe/__x64_sys_bpf \
		kprobe/__x64_sys_readlink kretprobe/__x64_sys_readlink \
		kprobe/__x64_sys_readlinkat kretprobe/__x64_sys_readlinkat \
		kprobe/__x64_sys_open kretprobe/__x64_sys_open \
		kprobe/__x64_sys_openat kretprobe/__x64_sys_openat \
		kprobe/__x64_sys_recvmmsg kretprobe/__x64_sys_recvmmsg \
		kprobe/veilbpf_readextra kretprobe/veilbpf_readextra; do \
		hex=$$(objdump -h $(BUILD)/veilbpf_compat.bpf.o | awk -v s="$$sec" '$$2==s {print $$3}'); \
		test -n "$$hex" || { echo "missing section $$sec"; exit 1; }; \
		size=$$((0x$$hex / 8)); \
		echo "compat $$sec: $$size insns"; \
		test $$size -lt 4096 || { echo "ERROR: $$sec exceeds 4096 insns"; exit 1; }; \
	done

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/veilbpf_modern.bpf.o: $(BPF_DIR)/veilbpf.bpf.c | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) $(MODERN_CHUNKS) -c $< -o $@

$(BUILD)/veilbpf_legacy.bpf.o: $(BPF_DIR)/veilbpf.bpf.c | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) $(LEGACY_CHUNKS) -c $< -o $@

$(BUILD)/veilbpf_compat.bpf.o: $(BPF_DIR)/veilbpf.bpf.c | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) $(COMPAT_CHUNKS) -c $< -o $@

$(BUILD)/veilbpf_lsm.bpf.o: $(BPF_DIR)/veilbpf_lsm.bpf.c $(VMLINUX) | $(BUILD)
	$(CLANG) $(BPF_CFLAGS) -I$(BPF_DIR) -c $< -o $@

$(BUILD)/embed.o: src/embed.S $(BUILD)/veilbpf_modern.bpf.o $(BUILD)/veilbpf_legacy.bpf.o $(BUILD)/veilbpf_compat.bpf.o $(BUILD)/veilbpf_lsm.bpf.o
	cd $(BUILD) && $(CC) -c ../src/embed.S -o embed.o

$(BUILD)/%.o: src/%.c src/veilbpf.h | $(BUILD)
	$(CC) -O2 -g -Wall -Wextra -Wno-unused-parameter -c $< -o $@

veilbpf: $(SRV_OBJS) $(BUILD)/embed.o
	$(CC) $(LDFLAGS) -o $@ $(SRV_OBJS) $(BUILD)/embed.o $(LDLIBS)

clean:
	rm -rf $(BUILD) veilbpf

regen-vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > $(VMLINUX)
