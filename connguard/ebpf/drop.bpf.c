// SPDX-License-Identifier: Apache-2.0
// Drops packets of blocked addresses to ConnGuard's own ports, before the
// kernel's TCP/IP stack sees them. `src/drops.rs` loads this program and fills
// BLOCKED; everything else, SSH included, always passes. Build: ebpf/build.sh.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name
#define htons(x) __builtin_bswap16(x)
#define ntohs(x) __builtin_bswap16(x)
#define htonl(x) __builtin_bswap32(x)

static void *(*lookup)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static __u64 (*monotonic_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;

// ::ffff:a.b.c.d, or the first 64 bits of an IPv6 address.
struct source {
    __u32 word[4];
};
struct block {
    __u64 until; // CLOCK_MONOTONIC, ns: an entry nobody removes ends by itself
    __u64 dropped;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct source);
    __type(value, struct block);
} BLOCKED SEC(".maps");

// IP protocol << 16 | destination port, set at load time; 0 is unused.
#define MAX_PORTS 8
const volatile __u32 PORTS[MAX_PORTS] = {};

SEC("xdp")
int connguard_drop(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    struct source source = {};
    __u8 protocol;
    void *l4;

    if ((void *)(eth + 1) > end)
        return XDP_PASS;
    if (eth->h_proto == htons(ETH_P_IP)) {
        struct iphdr *ip = (void *)(eth + 1);
        // A later fragment has no ports, and is useless without the first.
        if ((void *)(ip + 1) > end || ip->frag_off & htons(0x1fff))
            return XDP_PASS;
        source.word[2] = htonl(0xffff);
        source.word[3] = ip->saddr;
        protocol = ip->protocol;
        l4 = (void *)ip + ip->ihl * 4;
    } else if (eth->h_proto == htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip = (void *)(eth + 1);
        if ((void *)(ip + 1) > end)
            return XDP_PASS;
        source.word[0] = ip->saddr.s6_addr32[0];
        source.word[1] = ip->saddr.s6_addr32[1];
        protocol = ip->nexthdr;
        l4 = ip + 1;
    } else {
        return XDP_PASS;
    }

    struct block *block = lookup(&BLOCKED, &source);
    if (!block || monotonic_ns() >= block->until)
        return XDP_PASS;

    // IPv6 extension headers in front of the ports.
    for (int i = 0; i < 4; i++) {
        __u8 *ext = l4;
        if (protocol != IPPROTO_HOPOPTS && protocol != IPPROTO_ROUTING &&
            protocol != IPPROTO_FRAGMENT && protocol != IPPROTO_DSTOPTS)
            break;
        if ((void *)(ext + 8) > end)
            return XDP_PASS;
        int fragment = protocol == IPPROTO_FRAGMENT;
        if (fragment && *(__be16 *)(ext + 2) & htons(0xfff8))
            return XDP_PASS;
        protocol = ext[0];
        l4 += fragment ? 8 : (ext[1] + 1) * 8;
    }

    __be16 *ports = l4;
    if ((void *)(ports + 2) > end)
        return XDP_PASS;
    __u32 target = (__u32)protocol << 16 | ntohs(ports[1]);
    for (int i = 0; i < MAX_PORTS; i++) {
        if (PORTS[i] && PORTS[i] == target) {
            __sync_fetch_and_add(&block->dropped, 1);
            return XDP_DROP;
        }
    }
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Apache-2.0";
