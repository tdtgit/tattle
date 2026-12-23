// Privileged eBPF programs for --capture=ebpf on Linux.
//
// Build from the repository root with `make ebpf-object` (output is
// internal/tattle/ebpf_capture.o, embedded into the Go binary).
//
// The capture programs only observe IPv4/IPv6 connect/sendto/sendmsg for
// processes in the session cgroup. Cgroup hooks enforce deny in check/--block
// by returning 0, which makes the kernel reject the operation with EPERM.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2
#define AF_INET6 10
#define SOCK_DGRAM 2
#define DNS_MAX 128
#define COMM_LEN 16

struct pt_regs;

struct capture_event {
	__u32 pid;
	__u16 port; // network byte order
	__u8 proto; // 0 tcp, 1 udp
	__u8 family; // 4 or 6
	__u8 ip[16];
	__u8 comm[COMM_LEN];
	__u16 dns_len;
	__u16 pad;
	__u8 dns[DNS_MAX];
};

struct config {
	__u64 cgroup_id;
	__u32 arg1_off;
	__u32 arg2_off;
	__u32 arg3_off;
	__u32 deny;
};

struct pending_dns {
	__u32 pid;
	__u16 len;
	__u16 pad;
	__u8 data[DNS_MAX];
};

struct sys_enter_ctx {
	__u64 common;
	__s64 id;
	__u64 args[6];
};

struct iovec_ll {
	__u64 base;
	__u64 len;
};

struct user_msghdr_ll {
	__u64 name;
	__u32 namelen;
	__u32 pad;
	__u64 iov;
	__u64 iovlen;
};

struct mmsghdr_ll {
	__u64 name;
	__u32 namelen;
	__u32 pad0;
	__u64 iov;
	__u64 iovlen;
	__u64 control;
	__u64 controllen;
	__u32 flags;
	__u32 pad1;
	__u32 msg_len;
	__u32 pad2;
};

#define MMSG_MAX 8

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct config);
} cfg SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pending_dns);
} pending_dns SEC(".maps");

static __always_inline int is_target(void)
{
	__u32 key = 0;
	struct config *c = bpf_map_lookup_elem(&cfg, &key);
	if (!c || !c->cgroup_id)
		return 0;
	return bpf_get_current_cgroup_id() == c->cgroup_id;
}

static __always_inline void init_event(struct capture_event *ev)
{
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__builtin_memset(ev, 0, sizeof(*ev));
	ev->pid = pid_tgid >> 32;
	bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
}

// read_addr fills port/family/ip from a userspace sockaddr. Returns 1 on INET.
static __always_inline int read_addr(struct capture_event *ev, const void *uaddr, __u64 len)
{
	__u16 family = 0;
	if (!uaddr || len < 2)
		return 0;
	if (bpf_probe_read_user(&family, sizeof(family), uaddr) < 0)
		return 0;
	if (family == AF_INET) {
		if (len < 8)
			return 0;
		ev->family = 4;
		bpf_probe_read_user(&ev->port, sizeof(ev->port), (const char *)uaddr + 2);
		bpf_probe_read_user(ev->ip, 4, (const char *)uaddr + 4);
		return 1;
	}
	if (family == AF_INET6) {
		if (len < 24)
			return 0;
		ev->family = 6;
		bpf_probe_read_user(&ev->port, sizeof(ev->port), (const char *)uaddr + 2);
		bpf_probe_read_user(ev->ip, 16, (const char *)uaddr + 8);
		return 1;
	}
	return 0;
}

static __always_inline void read_payload(struct capture_event *ev, const void *buf, __u64 len)
{
	if (!buf || len > DNS_MAX)
		len = DNS_MAX;
	if (len == 0)
		return;
	if (bpf_probe_read_user(ev->dns, (__u32)len, buf) == 0)
		ev->dns_len = (__u16)len;
}

static __always_inline void emit(struct capture_event *ev)
{
	bpf_ringbuf_output(&events, ev, sizeof(*ev), 0);
}

static __always_inline int read_addr_kernel(struct capture_event *ev, const void *addr, __u64 len)
{
	__u16 family = 0;
	if (!addr || len < 2)
		return 0;
	if (bpf_probe_read_kernel(&family, sizeof(family), addr) < 0)
		return 0;
	if (family == AF_INET) {
		if (len < 8)
			return 0;
		ev->family = 4;
		bpf_probe_read_kernel(&ev->port, sizeof(ev->port), (const char *)addr + 2);
		bpf_probe_read_kernel(ev->ip, 4, (const char *)addr + 4);
		return 1;
	}
	if (family == AF_INET6) {
		if (len < 24)
			return 0;
		ev->family = 6;
		bpf_probe_read_kernel(&ev->port, sizeof(ev->port), (const char *)addr + 2);
		bpf_probe_read_kernel(ev->ip, 16, (const char *)addr + 8);
		return 1;
	}
	return 0;
}

static __always_inline void stash_connected_udp(const void *buf, __u64 len)
{
	__u32 key = 0;
	struct pending_dns *p = bpf_map_lookup_elem(&pending_dns, &key);
	if (!p)
		return;
	p->pid = 0;
	p->len = 0;
	if (!buf || len < 12 || len > DNS_MAX)
		return;
	p->pid = bpf_get_current_pid_tgid() >> 32;
	p->len = (__u16)len;
	if (bpf_probe_read_user(p->data, (__u32)len, buf) < 0)
		p->len = 0;
}

static __always_inline void clear_connected_udp(void)
{
	__u32 key = 0;
	struct pending_dns *p = bpf_map_lookup_elem(&pending_dns, &key);
	if (p)
		p->len = 0;
}

static __always_inline __u64 kprobe_arg(struct pt_regs *ctx, int n)
{
	__u32 key = 0;
	struct config *c = bpf_map_lookup_elem(&cfg, &key);
	__u64 top = 0;
	__u32 off;
	if (!c)
		return 0;
	off = n == 1 ? c->arg1_off : (n == 2 ? c->arg2_off : c->arg3_off);
	bpf_probe_read_kernel(&top, sizeof(top), (const char *)ctx + off);
	return top;
}

static __always_inline int connect_kprobe(struct pt_regs *ctx, __u32 udp)
{
	struct capture_event ev;
	__u32 key = 0;
	struct config *c;
	if (!is_target())
		return 0;
	if (udp) {
		c = bpf_map_lookup_elem(&cfg, &key);
		if (!c || !c->deny)
			return 0;
	}
	init_event(&ev);
	if (!read_addr_kernel(&ev, (const void *)kprobe_arg(ctx, 2), kprobe_arg(ctx, 3)))
		return 0;
	ev.proto = udp ? 1 : 0;
	emit(&ev);
	return 0;
}

SEC("kprobe/tcp_v4_pre_connect")
int trace_tcp4_pre_connect(struct pt_regs *ctx)
{
	return connect_kprobe(ctx, 0);
}

SEC("kprobe/tcp_v6_pre_connect")
int trace_tcp6_pre_connect(struct pt_regs *ctx)
{
	return connect_kprobe(ctx, 0);
}

SEC("kprobe/udp_pre_connect")
int trace_udp4_pre_connect(struct pt_regs *ctx)
{
	return connect_kprobe(ctx, 1);
}

SEC("kprobe/udpv6_pre_connect")
int trace_udp6_pre_connect(struct pt_regs *ctx)
{
	return connect_kprobe(ctx, 1);
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int trace_sendto(struct sys_enter_ctx *ctx)
{
	struct capture_event ev;
	if (!is_target())
		return 0;
	if (!ctx->args[4]) {
		stash_connected_udp((const void *)ctx->args[1], ctx->args[2]);
		return 0;
	}
	init_event(&ev);
	if (!read_addr(&ev, (const void *)ctx->args[4], ctx->args[5]))
		return 0;
	clear_connected_udp();
	ev.proto = 1;
	if (ev.port == bpf_htons(53))
		read_payload(&ev, (const void *)ctx->args[1], ctx->args[2]);
	emit(&ev);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int trace_sendmsg(struct sys_enter_ctx *ctx)
{
	struct capture_event ev;
	struct user_msghdr_ll mh;
	if (!is_target())
		return 0;
	if (bpf_probe_read_user(&mh, sizeof(mh), (const void *)ctx->args[1]) < 0)
		return 0;
	if (!mh.name) {
		if (mh.iov && mh.iovlen > 0) {
			struct iovec_ll iov;
			if (bpf_probe_read_user(&iov, sizeof(iov), (const void *)mh.iov) == 0)
				stash_connected_udp((const void *)iov.base, iov.len);
		}
		return 0;
	}
	if (mh.namelen < 2)
		return 0;
	init_event(&ev);
	if (!read_addr(&ev, (const void *)mh.name, mh.namelen))
		return 0;
	clear_connected_udp();
	ev.proto = 1;
	if (ev.port == bpf_htons(53) && mh.iov && mh.iovlen > 0) {
		struct iovec_ll iov;
		if (bpf_probe_read_user(&iov, sizeof(iov), (const void *)mh.iov) == 0)
			read_payload(&ev, (const void *)iov.base, iov.len);
	}
	emit(&ev);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendmmsg")
int trace_sendmmsg(struct sys_enter_ctx *ctx)
{
	__u64 vec = ctx->args[1];
	__u32 count = ctx->args[2];
	if (!is_target() || !vec || count == 0)
		return 0;
	if (count > MMSG_MAX)
		count = MMSG_MAX;
	for (__u32 i = 0; i < MMSG_MAX; i++) {
		struct mmsghdr_ll mh;
		struct capture_event ev;
		if (i >= count)
			break;
		if (bpf_probe_read_user(&mh, sizeof(mh), (const void *)(vec + i * sizeof(mh))) < 0)
			break;
		if (!mh.name) {
			if (count == 1 && mh.iov && mh.iovlen > 0) {
				struct iovec_ll iov;
				if (bpf_probe_read_user(&iov, sizeof(iov), (const void *)mh.iov) == 0)
					stash_connected_udp((const void *)iov.base, iov.len);
			}
			continue;
		}
		if (mh.namelen < 2)
			continue;
		init_event(&ev);
		if (!read_addr(&ev, (const void *)mh.name, mh.namelen))
			continue;
		clear_connected_udp();
		ev.proto = 1;
		if (ev.port == bpf_htons(53) && mh.iov && mh.iovlen > 0) {
			struct iovec_ll iov;
			if (bpf_probe_read_user(&iov, sizeof(iov), (const void *)mh.iov) == 0)
				read_payload(&ev, (const void *)iov.base, iov.len);
		}
		emit(&ev);
	}
	return 0;
}

static __always_inline int udp_sendmsg_kprobe(struct pt_regs *ctx, __u32 v6)
{
	struct capture_event ev;
	__u64 sk = kprobe_arg(ctx, 1);
	__u32 key = 0;
	struct pending_dns *p;
	__be16 dport = 0;
	__u16 family = 0;
	if (!is_target() || !sk)
		return 0;
	p = bpf_map_lookup_elem(&pending_dns, &key);
	if (!p || p->len == 0 || p->pid != (__u32)(bpf_get_current_pid_tgid() >> 32))
		return 0;
	if (bpf_probe_read_kernel(&dport, sizeof(dport), (const char *)sk + 12) < 0 ||
	    bpf_probe_read_kernel(&family, sizeof(family), (const char *)sk + 16) < 0)
		return 0;
	if (dport != bpf_htons(53) || (v6 ? family != AF_INET6 : family != AF_INET)) {
		p->len = 0;
		return 0;
	}
	init_event(&ev);
	ev.proto = 1;
	ev.port = dport;
	if (v6) {
		ev.family = 6;
		bpf_probe_read_kernel(ev.ip, 16, (const char *)sk + 56);
	} else {
		ev.family = 4;
		bpf_probe_read_kernel(ev.ip, 4, (const char *)sk);
	}
	__u16 dns_len = p->len;
	if (dns_len > DNS_MAX)
		dns_len = DNS_MAX;
	ev.dns_len = dns_len;
	bpf_probe_read_kernel(ev.dns, dns_len, p->data);
	p->len = 0;
	emit(&ev);
	return 0;
}

SEC("kprobe/udp_sendmsg")
int trace_udp_sendmsg4(struct pt_regs *ctx)
{
	return udp_sendmsg_kprobe(ctx, 0);
}

SEC("kprobe/udpv6_sendmsg")
int trace_udp_sendmsg6(struct pt_regs *ctx)
{
	return udp_sendmsg_kprobe(ctx, 1);
}

SEC("cgroup/connect4")
int deny_connect4(struct bpf_sock_addr *ctx)
{
	return 0;
}

SEC("cgroup/connect6")
int deny_connect6(struct bpf_sock_addr *ctx)
{
	return 0;
}

SEC("cgroup/sendmsg4")
int deny_sendmsg4(struct bpf_sock_addr *ctx)
{
	return 0;
}

SEC("cgroup/sendmsg6")
int deny_sendmsg6(struct bpf_sock_addr *ctx)
{
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
