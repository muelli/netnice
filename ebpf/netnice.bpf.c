// SPDX-License-Identifier: AGPL-3.0-or-later
// netnice eBPF programs. Mark sockets from netnice cgroups as bulk traffic.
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

#define DSCP_CS1 0x20
#define ECN_MASK 0x03
#define TC_PRIO_BULK 2
#define MAX_DEPTH 8

// The kernel gives these context types (stable UAPI layout).
struct bpf_sock {
	__u32 bound_dev_if;
	__u32 family;
	__u32 type;
	__u32 protocol;
	__u32 mark;
	__u32 priority;
};

struct bpf_sock_addr;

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

// Return 1 if the current task is in a cgroup named "netnice-*" or "netnice.*",
// or below such a cgroup.
static __always_inline int in_netnice_cgroup(void)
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
		char buf[8] = {};

		if (!cg)
			return 0;
		if (bpf_probe_read_kernel(&kn, sizeof(kn), CORE(&cg->kn)))
			return 0;
		if (bpf_probe_read_kernel(&name, sizeof(name), CORE(&kn->name)))
			return 0;
		if (bpf_probe_read_kernel(buf, sizeof(buf), name))
			return 0;
		if (buf[0] == 'n' && buf[1] == 'e' && buf[2] == 't' && buf[3] == 'n' &&
		    buf[4] == 'i' && buf[5] == 'c' && buf[6] == 'e' &&
		    (buf[7] == '-' || buf[7] == '.'))
			return 1;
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

SEC("cgroup/sock_create")
int netnice_sock_create(struct bpf_sock *sk)
{
	if (in_netnice_cgroup())
		sk->priority = TC_PRIO_BULK;
	return 1;
}

SEC("cgroup/connect4")
int netnice_connect4(struct bpf_sock_addr *ctx)
{
	if (in_netnice_cgroup())
		mark_socket(ctx, SOL_IP, IP_TOS);
	return 1;
}

SEC("cgroup/connect6")
int netnice_connect6(struct bpf_sock_addr *ctx)
{
	if (in_netnice_cgroup())
		mark_socket(ctx, SOL_IPV6, IPV6_TCLASS);
	return 1;
}

SEC("cgroup/bind4")
int netnice_bind4(struct bpf_sock_addr *ctx)
{
	if (in_netnice_cgroup())
		mark_socket(ctx, SOL_IP, IP_TOS);
	return 1;
}

SEC("cgroup/bind6")
int netnice_bind6(struct bpf_sock_addr *ctx)
{
	if (in_netnice_cgroup())
		mark_socket(ctx, SOL_IPV6, IPV6_TCLASS);
	return 1;
}

SEC("cgroup/sendmsg4")
int netnice_sendmsg4(struct bpf_sock_addr *ctx)
{
	if (in_netnice_cgroup())
		mark_socket(ctx, SOL_IP, IP_TOS);
	return 1;
}

SEC("cgroup/sendmsg6")
int netnice_sendmsg6(struct bpf_sock_addr *ctx)
{
	if (in_netnice_cgroup())
		mark_socket(ctx, SOL_IPV6, IPV6_TCLASS);
	return 1;
}

// bpf_probe_read_kernel needs a GPL-compatible license. The kernel does not know "AGPL".
char _license[] SEC("license") = "GPL";
