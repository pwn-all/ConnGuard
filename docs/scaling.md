# Scaling

| Way | When | Needs |
| --- | --- | --- |
| [Larger host](#larger-host) | first | nothing: one process uses all cores |
| [Several site servers](#several-site-servers) | the site is the slow part | addresses in `WAF_UPSTREAM` |
| [Several nodes](#several-nodes) | throughput, or no outage when a node fails | a balancer that passes packets on, one key |
| [Separate verifier](../integrations/README.md) | many sites, or sites behind a CDN | gates at the sites, one verifier |

[Measured](#measured) figures are at the end.

## Larger host

Listeners, checks and forwarding share all cores. What one address may hold open
does not grow with the host; see [limits](waf.md#floods).

| Memory for | |
| --- | --- |
| packet capture | 128 MB, held by the kernel: not in the limit of a service or container |
| the process | 20 to 35 MB |
| open connections | about 30 KB each, with the kernel's part |
| open checks (20,000 at most), fingerprints and counts of the last minutes | up to about 100 MB |

TCP connections may take half of the memory: of the host without the capture, or of the
service's own limit (`MemoryMax=`, a container's `mem_limit`; cgroup v2), whichever is
smaller; and at most half of the service's open files (`LimitNOFILE=`, a container's
`nofile`). Above that a new one is closed. Once half of the places are taken, one address
gets a 32nd of them, besides its [own limit](../connguard/deploy/README.md). A container
does not see a limit of a group above it: give it its own.

| Host | 512 MB | 1 GB | 2 GB | 4 GB | 8 GB |
| --- | --- | --- | --- | --- | --- |
| Open connections, about | 6,100 | 14,300 | 30,700 | 63,500 | 129,000 |

## Several site servers

```sh
WAF_UPSTREAM=http://10.0.0.5:8000,http://10.0.0.6:8000
```

- A request goes to the server with the fewest open requests. Equal ones take
  turns.
- A server is left out for 5 seconds when it takes no connection within 5 seconds, or
  leaves three requests in a row without an answer: it closes the connection, or the
  visitor leaves after more than 30 seconds (uploads do not count). Then one request tries it, and another
  every 5 seconds until it answers. When all are left out, requests try them all the same.
  With names instead of addresses the resolver's time comes on top.
- The request goes to another server, three in all, only if no connection was
  made. One that a server had begun to receive is answered with `502`, never sent
  twice.
- An error page of a server is an answer: ConnGuard does not look for the reason.
- A WebSocket does not count as an open request.
- One visitor's requests reach different servers. Keep sessions in a shared store,
  or put a balancer with sticky sessions behind ConnGuard.
- `/metrics` has `connguard_upstream_up` and `connguard_upstream_open_requests`.

## Several nodes

Each node is a full ConnGuard. They share a key and settings, no state:

| State | Where | Between nodes |
| --- | --- | --- |
| Clearance | signed cookie | valid on every node with the same key, host name, `epoch` and `clearance_secs` |
| Open check, fingerprints of the connection | memory of the node that got the packets | ends with the node: the visitor has to load the page again |
| Blocks, counts of `limit` rules and floods | memory of the node | right as long as the balancer keeps an address on one node |
| `clearance_per_minute`, `busy_per_minute`, `network_per_minute` | memory of the node | each node counts for itself |
| Settings and rules | `guard.json` | distributed by you |
| Events, metrics | node | collect from each |

### Balancer

It has to

- pass the visitor's packets on unchanged: a balancer that ends TCP or TLS
  (HAProxy, nginx, an application load balancer, a CDN) is what ConnGuard would
  fingerprint,
- choose the node by the **source address only**, for TCP 80, 443 and 8443 and UDP 443
  and 3478 together: one check uses all of them,
- move few addresses when a node comes or goes.

| Balancer | Source address only |
| --- | --- |
| Linux IPVS or keepalived, direct routing, scheduler `mh` | with one firewall mark for all ports |
| Cloud network balancer that keeps the client address and does not end TCP | with affinity by client address |
| Routers with equal-cost paths, anycast | if they hash the source address alone, not the ports |
| DNS with several A records | no: a browser may change the address within one check. For regions, each with a cluster of its own |

Tested: IPVS with direct routing in network namespaces, IPv4.

IPVS with `192.0.2.1` as the address of the service and nodes `192.0.2.11` to `.13`
on the same network:

```sh
# balancer, with an address of its own besides 192.0.2.1
nft -f - <<'EOF'
table ip connguard {
  chain mark {
    type filter hook prerouting priority mangle;
    ip daddr 192.0.2.1 tcp dport { 80, 443, 8443 } meta mark set 1
    ip daddr 192.0.2.1 udp dport { 443, 3478 } meta mark set 1
  }
}
EOF
ipvsadm -A -f 1 -s mh -b mh-fallback
for node in 11 12 13; do ipvsadm -a -f 1 -r 192.0.2.$node -g; done

# each node: has the address, but does not say so
sysctl -w net.ipv4.conf.all.arp_ignore=1 net.ipv4.conf.all.arp_announce=2
ip addr add 192.0.2.1/32 dev lo
```

Each node answers the WebRTC check from the address of the service:
`TURN_BIND_ADDR=192.0.2.1:3478`.

keepalived does the same from its configuration and asks for the
[health](#health-and-stopping) of the nodes (`HTTP_GET`). Set `inhibit_on_failure` for
each node: without it, open connections to a node that is stopping are cut. With
`ipvsadm`, give such a node the weight 0 (`-e ... -w 0`) before you delete it.

### Nodes

- `FP_HMAC_SECRET`: the same 64 hex digits on each (`openssl rand -hex 32`), in a file
  of mode `0600` named with `EnvironmentFile=`.
- The same release, `guard.json`, GeoIP databases and certificate, and clocks that
  agree within some seconds.
- One location: [round-trip bands](../connguard/deploy/GEO_RTT.md) hold for one
  data centre.
- With the DNS-leak probe, a zone of its own per node (`DNS_PROBE_ZONE`), as the
  resolver's query comes from another address than the visitor.
- Certificates: a DNS challenge, or one host that renews and copies. An HTTP challenge
  may reach another node than the one that asked.

`guard.json` is read again within 5 seconds, so any tool that replaces the file by
renaming works: Ansible, `rsync`, a mounted ConfigMap.

```sh
# on the node whose web interface is used for changes
for node in 12 13; do
  rsync --chown=connguard:connguard /var/lib/connguard/guard.json root@192.0.2.$node:/var/lib/connguard/
done
```

Make changes on one node only. A node refuses a file with a key its release does not
know and keeps its settings. The web interface writes every key it knows, so update all
nodes before you save there, and before you go back to an older release remove the keys
it does not know, `clearance_per_minute` for one before 0.3.

What a visitor sends from another address than the page's, such as WebRTC over a
second provider, can reach another node and is not seen there. That can hide a proxy, or
leave out what would have lowered a score.

### Health and stopping

`GET /__connguard/health` on port 80 answers `200` when the node takes visitors and
`503` when it is starting or stopping, under any host name. A node whose
[connections](#larger-host) are all taken does not answer.

| `CONNGUARD_DRAIN_SECS` | On `systemctl stop` or `restart` |
| --- | --- |
| `0`, default | ends at once: the shortest gap for a single host |
| up to `60` | answers `503` to the balancer and serves on for that long, then takes no new connection and lets open requests end, 10 seconds at most. WebSockets, and what goes to `SNI_PASSTHROUGH_SOCKET`, are cut then |

Set it above the time the balancer takes to notice: interval × retries. Update
one node after the other.

A node that fails without notice costs the requests it had open and those of its
visitors until the balancer has noticed.

## Measured

ConnGuard 0.3.0 in front of a site of 1 KB, the site on the same cores; setup as in the
[comparison](comparison.md#cost).

| | 1 core | 2 cores | 4 cores ¹ |
| --- | --- | --- | --- |
| Cleared requests per second | 10,800 | 17,100 | 18,500 |
| Check pages per second | 15,600 | 23,800 | 24,500 |
| New TLS connections with a check page per second | 2,750 | 4,000 | 6,100 |

| Each node held to half a core ² | 1 node | 2 nodes | 3 nodes |
| --- | --- | --- | --- |
| Cleared requests per second | 4,650 | 12,100 | 20,000 |
| Check pages per second | 4,000 | 8,500 | 14,400 |

| Event | Result |
| --- | --- |
| one address, 3,000 requests per second without a clearance | blocked after 1,200, then dropped by XDP at 0.03 core |
| 200 addresses, 8,000 such requests per second, blocking off | cleared visitor p95 151 ms; 3 of 3 new visitors reach the site in 5.3 to 7.6 s |
| 20,000 connections, memory limited to 512 MB | 8,192 are served, the others closed; 292 MB at most, 130 MB 10 s after |
| three addresses with 5,000 connections each, the same limit | they get 4,096, 256 and 256; other visitors are served |
| `kill -9` on a single host | answers again after 1 s and systemd's 3 s; clearances stay valid |
| node stops with `CONNGUARD_DRAIN_SECS=4` | none of 1,121 requests over TCP and 4,306 over HTTP/3 lost |
| `kill -9` on one of three nodes | requests to it fail for 0.5 s, the balancer's interval |
| one of two site servers ends | 0 to 2 of 300 orders answered with `502`, none sent twice |

¹ The load generators and their network were the limit: ConnGuard used 1.9, 2.6 and 3.1
of the 4 cores.<br>
² By a quota, which makes each request dearer than on a whole core; all on one host.
