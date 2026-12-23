# Regenerate the embedded eBPF capture object. Needs clang, libbpf-dev, and
# Linux userspace headers (libc6-dev).
CLANG ?= clang
CC ?= cc
BPF_CFLAGS ?= -target bpfel -O2 -g -I/usr/include/bpf -I/usr/include/$(shell $(CC) -dumpmachine)

.PHONY: ebpf-object
ebpf-object:
	$(CLANG) $(BPF_CFLAGS) -c internal/tattle/bpf/ebpf_capture.c -o internal/tattle/ebpf_capture.o
