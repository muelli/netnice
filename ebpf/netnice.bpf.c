// SPDX-License-Identifier: AGPL-3.0-or-later
// netnice eBPF programs. Mark sockets from netnice cgroups as bulk traffic,
// and set the TCP congestion control of their TCP sockets (TCP-LP by default).
// Any user can make a cgroup with such a name. This is safe: the marks only lower the priority.
// Build: clang -O2 -g -target bpf -c netnice.bpf.c -o netnice.bpf.o

typedef unsigned char __u8;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __always_inline inline __attribute__((always_inline))
#define CORE(expr) __builtin_preserve_access_index(expr)

#define SOL_SOCKET 1
#define SO_PRIORITY 12
#define SOL_IP 0
#define IP_TOS 1
#define SOL_IPV6 41
#define IPV6_TCLASS 67
#define SOL_TCP 6
#define TCP_CONGESTION 13
#define SOCK_STREAM 1
#define IPPROTO_TCP 6

#define DSCP_CS1 0x20
#define ECN_MASK 0x03
#define TC_PRIO_BULK 2
#define MAX_DEPTH 8
#define CC_NAME_MAX 16

// Results of netnice_match().
#define NO_MATCH 0
#define MATCH 1
#define MATCH_KEEP_CC 2

// The name of the TCP congestion control. The loader sets it. An empty name disables it.
const volatile char tcp_cc[CC_NAME_MAX] = "lp";

// The kernel gives these context types (stable UAPI layout).
struct bpf_sock {
	__u32 bound_dev_if;
	__u32 family;
	__u32 type;
	__u32 protocol;
	__u32 mark;
	__u32 priority;
};

struct bpf_sock_addr {
	__u32 user_family;
	__u32 user_ip4;
	__u32 user_ip6[4];
	__u32 user_port;
	__u32 family;
	__u32 type;
	__u32 protocol;
};

// Kernel types. CO-RE relocates the field offsets at load time.
struct kernfs_node {
	const char *name;
} __attribute__((preserve_access_index));

struct cgroup_subsys_state {
	struct cgroup_subsys_state *parent;
} __attribute__((preserve_access_index));

struct cgroup {
	struct cgroup_subsys_state self;
	struct kernfs_node *kn;
} __attribute__((preserve_access_index));

struct css_set {
	struct cgroup *dfl_cgrp;
} __attribute__((preserve_access_index));

struct task_struct {
	struct css_set *cgroups;
} __attribute__((preserve_access_index));

// Helper IDs come from the UAPI enum bpf_func_id.
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *)113;
static __u64 (*bpf_get_current_task)(void) = (void *)35;
static long (*bpf_setsockopt)(void *ctx, int level, int opt, void *val, int len) = (void *)49;
static long (*bpf_getsockopt)(void *ctx, int level, int opt, void *val, int len) = (void *)57;
static long (*bpf_probe_read_kernel_str)(void *dst, __u32 size, const void *src) = (void *)115;

// Find the nearest cgroup of the current task, or of its ancestors, named "netnice-*" or "netnice.*".
// Return MATCH_KEEP_CC if its name starts with "netnice-keepcc-", else MATCH. Return NO_MATCH if none.
static __always_inline int netnice_match(void)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct css_set *cset = 0;
	struct cgroup *cg = 0;

	if (bpf_probe_read_kernel(&cset, sizeof(cset), CORE(&task->cgroups)))
		return 0;
	if (bpf_probe_read_kernel(&cg, sizeof(cg), CORE(&cset->dfl_cgrp)))
		return 0;

#pragma unroll
	for (int i = 0; i < MAX_DEPTH; i++) {
		struct kernfs_node *kn = 0;
		const char *name = 0;
		char buf[CC_NAME_MAX] = {};

		if (!cg)
			return 0;
		if (bpf_probe_read_kernel(&kn, sizeof(kn), CORE(&cg->kn)))
			return 0;
		if (bpf_probe_read_kernel(&name, sizeof(name), CORE(&kn->name)))
			return 0;
		// The _str helper stops at the NUL. Thus it does not read after a short name.
		if (bpf_probe_read_kernel_str(buf, sizeof(buf), name) < 0)
			return 0;
		if (buf[0] == 'n' && buf[1] == 'e' && buf[2] == 't' && buf[3] == 'n' &&
		    buf[4] == 'i' && buf[5] == 'c' && buf[6] == 'e' &&
		    (buf[7] == '-' || buf[7] == '.')) {
			if (buf[7] == '-' && buf[8] == 'k' && buf[9] == 'e' && buf[10] == 'e' &&
			    buf[11] == 'p' && buf[12] == 'c' && buf[13] == 'c' && buf[14] == '-')
				return MATCH_KEEP_CC;
			return MATCH;
		}
		// The css is the first member of struct cgroup, so the parent css is the parent cgroup.
		if (bpf_probe_read_kernel(&cg, sizeof(cg), CORE(&cg->self.parent)))
			return 0;
	}
	return 0;
}

// Set the DSCP first. IP_TOS changes sk_priority, so set SO_PRIORITY last.
static __always_inline void mark_socket(void *ctx, int level, int opt)
{
	int tos = 0;
	int prio = TC_PRIO_BULK;

	bpf_getsockopt(ctx, level, opt, &tos, sizeof(tos));
	tos = DSCP_CS1 | (tos & ECN_MASK);
	bpf_setsockopt(ctx, level, opt, &tos, sizeof(tos));
	bpf_setsockopt(ctx, SOL_SOCKET, SO_PRIORITY, &prio, sizeof(prio));
}

// Set the TCP congestion control of a TCP socket. Ignore errors: the socket works without it.
// In BPF, the kernel does not load a missing module.
static __always_inline void set_tcp_cc(struct bpf_sock_addr *ctx)
{
	char name[CC_NAME_MAX];

	if (ctx->type != SOCK_STREAM || ctx->protocol != IPPROTO_TCP || !tcp_cc[0])
		return;
	// Copy the name to the stack. Thus the helper gets a plain buffer on all kernels.
#pragma unroll
	for (int i = 0; i < CC_NAME_MAX; i++)
		name[i] = tcp_cc[i];
	name[CC_NAME_MAX - 1] = 0;
	bpf_setsockopt(ctx, SOL_TCP, TCP_CONGESTION, name, sizeof(name));
}

// Mark the socket. Then set the TCP congestion control, unless the cgroup asks to keep it.
static __always_inline void mark_stream(struct bpf_sock_addr *ctx, int level, int opt)
{
	int match = netnice_match();

	if (match == NO_MATCH)
		return;
	mark_socket(ctx, level, opt);
	if (match != MATCH_KEEP_CC)
		set_tcp_cc(ctx);
}

SEC("cgroup/sock_create")
int netnice_sock_create(struct bpf_sock *sk)
{
	if (netnice_match() != NO_MATCH)
		sk->priority = TC_PRIO_BULK;
	return 1;
}

SEC("cgroup/connect4")
int netnice_connect4(struct bpf_sock_addr *ctx)
{
	mark_stream(ctx, SOL_IP, IP_TOS);
	return 1;
}

SEC("cgroup/connect6")
int netnice_connect6(struct bpf_sock_addr *ctx)
{
	mark_stream(ctx, SOL_IPV6, IPV6_TCLASS);
	return 1;
}

SEC("cgroup/bind4")
int netnice_bind4(struct bpf_sock_addr *ctx)
{
	mark_stream(ctx, SOL_IP, IP_TOS);
	return 1;
}

SEC("cgroup/bind6")
int netnice_bind6(struct bpf_sock_addr *ctx)
{
	mark_stream(ctx, SOL_IPV6, IPV6_TCLASS);
	return 1;
}

SEC("cgroup/sendmsg4")
int netnice_sendmsg4(struct bpf_sock_addr *ctx)
{
	if (netnice_match() != NO_MATCH)
		mark_socket(ctx, SOL_IP, IP_TOS);
	return 1;
}

SEC("cgroup/sendmsg6")
int netnice_sendmsg6(struct bpf_sock_addr *ctx)
{
	if (netnice_match() != NO_MATCH)
		mark_socket(ctx, SOL_IPV6, IPV6_TCLASS);
	return 1;
}

// bpf_probe_read_kernel needs a GPL-compatible license. The kernel does not know "AGPL".
char _license[] SEC("license") = "GPL";
