// SPDX-License-Identifier: MIT
// Optional system.slice egress observer. Always pass the packet unchanged.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

struct flow {
    __u32 second;
    __u8 family, protocol;
    __be16 sport, dport;
    __u8 src[16], dst[16];
    __u16 reserved;
};

struct owner {
    __u64 first_ns, cookie, cgroup;
};

_Static_assert(sizeof(struct flow) == 44, "short.py key layout");
_Static_assert(sizeof(struct owner) == 24, "short.py value layout");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __uint(map_flags, BPF_F_RDONLY);
    __type(key, struct flow);
    __type(value, struct owner);
} recent SEC(".maps");

SEC("cgroup_skb/egress")
int mts_short(struct __sk_buff *skb)
{
    struct flow key = {};
    __u8 version;
    __u32 offset;

    if (bpf_skb_load_bytes(skb, 0, &version, 1))
        return 1;
    key.family = version >> 4;
    if (key.family == 4) {
        __be16 frag;
        offset = (version & 15) * 4;
        if (offset < 20 || bpf_skb_load_bytes(skb, 6, &frag, 2) ||
            (frag & bpf_htons(0x3fff)) ||
            bpf_skb_load_bytes(skb, 9, &key.protocol, 1) ||
            bpf_skb_load_bytes(skb, 12, key.src, 4) ||
            bpf_skb_load_bytes(skb, 16, key.dst, 4))
            return 1;
    } else if (key.family == 6) {
        offset = 40;
        if (bpf_skb_load_bytes(skb, 6, &key.protocol, 1) ||
            bpf_skb_load_bytes(skb, 8, key.src, 16) ||
            bpf_skb_load_bytes(skb, 24, key.dst, 16))
            return 1;
    } else {
        return 1;
    }
    if (key.protocol == 6) {
        __u8 flags;
        if (bpf_skb_load_bytes(skb, offset + 13, &flags, 1) ||
            (flags & 0x17) != 0x02) // SYN without FIN, RST or ACK
            return 1;
    } else if (key.protocol != 17) {
        return 1;
    }
    if (bpf_skb_load_bytes(skb, offset, &key.sport, 4))
        return 1;

    __u64 now = bpf_ktime_get_ns();
    key.second = now / 1000000000ULL;
    struct owner current = {now, bpf_get_socket_cookie(skb), bpf_skb_cgroup_id(skb)};
    struct owner *old = bpf_map_lookup_elem(&recent, &key);
    if (!old) {
        if (!bpf_map_update_elem(&recent, &key, &current, BPF_NOEXIST))
            return 1;
        old = bpf_map_lookup_elem(&recent, &key);
    }
    // A competing sender poisons this slot for the remainder of the second.
    if (old && (old->cookie != current.cookie || old->cgroup != current.cgroup))
        old->cgroup = 0;
    return 1;
}

char LICENSE[] SEC("license") = "MIT";
