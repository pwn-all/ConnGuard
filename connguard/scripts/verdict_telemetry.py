#!/usr/bin/env python3
"""Calibration counts for the behavioural rules, from ConnGuard's `me_verdict` lines.

    journalctl -u connguard -o json --since -7d | python3 -I scripts/verdict_telemetry.py
    journalctl -u connguard -o cat --since today | python3 -I scripts/verdict_telemetry.py
    journalctl -u connguard -o json | python3 -I scripts/verdict_telemetry.py --state FILE

Reads the server-measured features each decision line ends with:
`seq=` (which `/me` of its page, counted by the server), `hp=` (decoys delivered, `t` trap,
`x` exclusive pointer beacons), `beh=` (the page token's request-timing series) and `ws=` (the
page's three `/ws` timing connections completed; `1l` when the server itself fell behind while it
timed them, so no high app RTT was scored), `ws_ping=` (the class the
WebSocket ping comparison fell into, logged with 0 points) and
`relay_leg=` (the range of the network leg hidden behind the TCP handshake, `network.relay_leg`),
both counted per SYN `label=` and crossed with each other, `clock=` (the class of the page load's
TCP timestamp clock, which `network.tcp_relay` reads under a desktop Linux Chromium page) and
`icmp=` (the ICMP echo comparison, 0 points, `-` while the probe is off), counted per SYN `label=`;
lines without them count as `-`. `tls_relay=own/page` (the TLS reply timing's class on the
connection itself and on the page's `/ws`, 0 points) is counted per SYN
`label=` for each view, crossed own x page, and on verdicts with anonymity 0; lines without it count as
`-/-`. The sniffer's `capture_stats ... tls_relay=class:n,...` counters (every TLS connection to 443,
JavaScript or not) are summed.
`shadow=rule:0|1` names each rule on trial (in shadow) the verdict judged and whether
it fired: counted per protocol on `seq=1` verdicts against the promotion bar (PROMOTE). A `GET /me`
is logged only when a rule on trial judged it (`page_then_me`, a
page's first navigation to `/me` on its connection, so one per page load): its line ends `get=1`
and `ua=` (the UA's engine family) with no page-load features, and only its shadow rules are
counted, also per `ua=`. Lines without `beh=` (and not `get=1`) are counted, then skipped.
Rates are given in `seq=1` verdicts (one per page load) and in distinct /24 or /48 prefixes. The
host's own traffic is left out: loopback and the /24 or /48 of every global address `ip -j addr`
lists, unless --no-default-excludes.

--state FILE adds this run to running totals kept across journald's 7-day window: counts,
value histograms and each run's top-prefix share (and, per shadow rule, its largest one-prefix
count, which bounds the share over the runs), never a prefix or a line. Entries at or
before the newest timestamp already counted are skipped, so it needs `-o json` input.
"""

import argparse
import collections
import datetime
import io
import ipaddress
import json
import os
import subprocess
import sys
import tempfile

# behavior_penalty's thresholds (src/bot_score.rs); ac counts only beside cv < AC_CV.
FLOORS = {"n": 10, "s": 30.0, "g": 1000.0}
BELOW = {"cv": 0.15, "mad": 0.10}
ABOVE = {"ac": 0.6}
AC_CV = 0.35
# The line rounds s and g to whole units and the ratios to two decimals: the true value
# lies within HALF of the logged one, so a value logged at a threshold can fall either side.
HALF = {"n": 0.0, "s": 0.5, "g": 0.5, "cv": 0.005, "mad": 0.005, "ac": 0.005}
RATES = {"r10": 100, "r60": 240}
LOOPBACK = ["127.0.0.0/8", "::1/128"]
PROTOS = ("h1", "h2", "h3")
# The promotion bar for a shadow rule, per protocol: eligible seq=1 verdicts, the largest
# one-prefix share of them, and fires among clean verdicts.
PROMOTE = {"eligible": 300, "top_prefix": 0.10, "clean_fires": 0.01}
RUN_ONLY = ("seen_before", "untimed")


def own_prefixes():
    """The /24 or /48 of each global address on this host's interfaces."""
    try:
        out = subprocess.run(
            ["ip", "-j", "addr"], capture_output=True, text=True, timeout=5, check=True
        ).stdout
        links = json.loads(out)
    except (OSError, subprocess.SubprocessError, ValueError):
        print("warning: `ip -j addr` failed; only loopback is excluded", file=sys.stderr)
        return []
    nets = []
    for link in links:
        for addr in link.get("addr_info", []):
            if addr.get("scope") != "global":
                continue
            ip = ipaddress.ip_address(addr["local"])
            nets.append(str(ipaddress.ip_network(f"{ip}/{24 if ip.version == 4 else 48}", strict=False)))
    return nets


def number(text):
    if text in (None, "", "-"):
        return None
    try:
        return float(text)
    except ValueError:
        return None


def parse(message):
    """The fields of one `me_verdict` line, or None for any other line."""
    at = message.find("me_verdict ")
    if at < 0:
        return None
    fields = {}
    for token in message[at + len("me_verdict "):].split():
        key, sep, value = token.partition("=")
        if sep:
            fields.setdefault(key, value)
    beh = {}
    for part in fields.get("beh", "").split(","):
        for key in ("mad", "cv", "ac", "n", "s", "g", "r"):
            if part.startswith(key):
                beh[key] = part[len(key):]
                break
    r10, _, r60 = beh.pop("r", "").partition("/")
    own, _, page = fields.get("tls_relay", "-/-").partition("/")
    hp = fields.get("hp", "")
    loaded, _, rest = hp.partition("/")
    total = rest.rstrip("tx")
    flags = rest[len(total):]
    return {
        "prefix": fields.get("ip_prefix", ""),
        "proto": fields.get("proto", "?"),
        "get": fields.get("get") == "1",
        "ua": fields.get("ua", "-"),
        "codes": {c for c in fields.get("codes", "").split(",") if c},
        "seq": int(fields["seq"]) if fields.get("seq", "").isdigit() else None,
        "legacy": "beh" not in fields,
        "hp": (int(loaded), int(total), "t" in flags, "x" in flags)
        if loaded.isdigit() and total.isdigit()
        else None,
        "beh": {
            "n": number(beh.get("n")),
            "s": number(beh.get("s")),
            "g": number(beh.get("g")),
            "cv": number(beh.get("cv")),
            "mad": number(beh.get("mad")),
            "ac": number(beh.get("ac")),
            "r10": number(r10),
            "r60": number(r60),
        },
        "ws": fields.get("ws"),
        "label": fields.get("label", "?"),
        "ws_ping": fields.get("ws_ping", "-"),
        "relay_leg": fields.get("relay_leg", "-"),
        "action": fields.get("action", "?"),
        "shadow": {
            rule: fired == "1"
            for rule, _, fired in (part.partition(":") for part in fields.get("shadow", "").split(","))
            if rule and fired in ("0", "1")
        },
        "clock": fields.get("clock", "-"),
        "icmp": fields.get("icmp", "-"),
        "tls_own": own or "-",
        "tls_page": page or "-",
        "anonymity": int(fields["anonymity"]) if fields.get("anonymity", "").isdigit() else None,
    }


def capture_relay(message):
    """The class counts of a `capture_stats` line's `tls_relay=`, or None for any other line."""
    at = message.find("capture_stats ")
    if at < 0:
        return None
    for token in message[at:].split():
        key, _, value = token.partition("=")
        if key == "tls_relay":
            counts = collections.Counter()
            for part in value.split(","):
                cls, _, n = part.partition(":")
                if n.isdigit():
                    counts[cls] += int(n)
            return counts
    return collections.Counter()


def compare(beh, key, op, limit):
    """True or False, or None when the logged rounding hides the answer; unmeasured is False."""
    v, h = beh[key], HALF[key]
    if v is None:
        return False
    if op == "<":
        yes, no = v + h < limit, v - h >= limit
    elif op == ">":
        yes, no = v - h > limit, v + h <= limit
    else:
        yes, no = v - h >= limit, v + h < limit
    return True if yes else False if no else None


def all3(values):
    values = list(values)
    return False if False in values else True if all(v is True for v in values) else None


def any3(values):
    values = list(values)
    return True if True in values else False if all(v is False for v in values) else None


def fires(beh):
    """Per metric and for the rule as behavior_penalty decides them: True, False or None."""
    floors = all3(compare(beh, k, ">=", f) for k, f in FLOORS.items())
    hits = {
        "cv": compare(beh, "cv", "<", BELOW["cv"]),
        "mad": compare(beh, "mad", "<", BELOW["mad"]),
        "ac": all3([compare(beh, "ac", ">", ABOVE["ac"]), compare(beh, "cv", "<", AC_CV)]),
    }
    hits["rule"] = any3(list(hits.values()))
    return floors, {k: all3([floors, hit]) for k, hit in hits.items()}


def entries(lines):
    """(timestamp in µs or None, message) from `journalctl -o json` or `-o cat` lines."""
    for line in lines:
        line = line.rstrip("\n")
        if line.startswith("{"):
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            message = entry.get("MESSAGE", "")
            if isinstance(message, list):
                message = bytes(message).decode("utf-8", "replace")
            ts = entry.get("__REALTIME_TIMESTAMP")
            yield (int(ts) if str(ts).isdigit() else None), str(message)
        else:
            yield None, line


def excluded(prefix, nets):
    try:
        net = ipaddress.ip_network(prefix, strict=False)
    except ValueError:
        return False
    return any(net.version == other.version and net.overlaps(other) for other in nets)


class Agg:
    """Counts and histograms (stored with --state); prefixes only for this run (never stored)."""

    def __init__(self):
        self.counts = collections.Counter()
        self.proto = collections.defaultdict(collections.Counter)
        self.codes = collections.defaultdict(collections.Counter)
        self.hist = collections.defaultdict(collections.Counter)
        # ws_ping, relay_leg, clock and icmp class counts of seq=1 verdicts, per
        # SYN label, and relay_leg classes per ws_ping class.
        self.ws_ping = collections.defaultdict(collections.Counter)
        self.relay_leg = collections.defaultdict(collections.Counter)
        self.ping_leg = collections.defaultdict(collections.Counter)
        # Shadow rules on seq=1 verdicts and get=1 lines, per "proto rule": eligible, fires,
        # clean, clean_fires.
        self.shadow = collections.defaultdict(collections.Counter)
        # The same on get=1 lines per "proto rule ua", ua the UA's engine family.
        self.shadow_ua = collections.defaultdict(collections.Counter)
        self.clock = collections.defaultdict(collections.Counter)
        self.icmp = collections.defaultdict(collections.Counter)
        # tls_relay own and page classes of seq=1 verdicts per SYN label, own x page, and per
        # view on verdicts with anonymity 0; the summed capture_stats counters.
        self.tls_own = collections.defaultdict(collections.Counter)
        self.tls_page = collections.defaultdict(collections.Counter)
        self.tls_cross = collections.defaultdict(collections.Counter)
        self.tls_anon0 = collections.defaultdict(collections.Counter)
        self.capture_relay = collections.Counter()
        self.windows = []
        self.last_ts = 0
        self.prefixes = collections.defaultdict(set)
        self.code_prefixes = collections.defaultdict(set)
        self.ws_ping_prefixes = collections.defaultdict(set)
        self.relay_leg_prefixes = collections.defaultdict(set)
        self.shadow_prefixes = collections.defaultdict(collections.Counter)
        self.shadow_fire_prefixes = collections.defaultdict(set)
        self.clock_prefixes = collections.defaultdict(set)
        self.icmp_prefixes = collections.defaultdict(set)
        self.tls_own_prefixes = collections.defaultdict(set)
        self.tls_page_prefixes = collections.defaultdict(set)
        self.seq1_by_prefix = collections.Counter()
        self.span = None

    def to_json(self):
        return {
            "version": 1,
            "last_ts": self.last_ts,
            "counts": self.counts,
            "proto": self.proto,
            "codes": self.codes,
            "hist": self.hist,
            "ws_ping": self.ws_ping,
            "relay_leg": self.relay_leg,
            "ping_leg": self.ping_leg,
            "shadow": self.shadow,
            "shadow_ua": self.shadow_ua,
            "clock": self.clock,
            "icmp": self.icmp,
            "tls_own": self.tls_own,
            "tls_page": self.tls_page,
            "tls_cross": self.tls_cross,
            "tls_anon0": self.tls_anon0,
            "capture_relay": self.capture_relay,
            "windows": self.windows,
        }

    @classmethod
    def from_json(cls, data):
        agg = cls()
        agg.last_ts = int(data.get("last_ts", 0))
        agg.counts.update(data.get("counts", {}))
        for key, attr in (
            ("proto", agg.proto),
            ("codes", agg.codes),
            ("hist", agg.hist),
            ("ws_ping", agg.ws_ping),
            ("relay_leg", agg.relay_leg),
            ("ping_leg", agg.ping_leg),
            ("shadow", agg.shadow),
            ("shadow_ua", agg.shadow_ua),
            ("clock", agg.clock),
            ("icmp", agg.icmp),
            ("tls_own", agg.tls_own),
            ("tls_page", agg.tls_page),
            ("tls_cross", agg.tls_cross),
            ("tls_anon0", agg.tls_anon0),
        ):
            for name, counter in data.get(key, {}).items():
                attr[name].update(counter)
        agg.capture_relay.update(data.get("capture_relay", {}))
        agg.windows = list(data.get("windows", []))
        return agg

    def merge(self, other):
        # What this run skipped says nothing about the traffic.
        self.counts.update({k: n for k, n in other.counts.items() if k not in RUN_ONLY})
        for mine, theirs in (
            (self.proto, other.proto),
            (self.codes, other.codes),
            (self.hist, other.hist),
            (self.ws_ping, other.ws_ping),
            (self.relay_leg, other.relay_leg),
            (self.ping_leg, other.ping_leg),
            (self.shadow, other.shadow),
            (self.shadow_ua, other.shadow_ua),
            (self.clock, other.clock),
            (self.icmp, other.icmp),
            (self.tls_own, other.tls_own),
            (self.tls_page, other.tls_page),
            (self.tls_cross, other.tls_cross),
            (self.tls_anon0, other.tls_anon0),
        ):
            for name, counter in theirs.items():
                mine[name].update(counter)
        self.capture_relay.update(other.capture_relay)
        self.windows.extend(other.windows)
        self.last_ts = max(self.last_ts, other.last_ts)

    def add(self, rec, ts):
        if ts is not None:
            lo, hi = self.span or (ts, ts)
            self.span = (min(lo, ts), max(hi, ts))
        proto = rec["proto"]
        if rec["get"]:
            # A GET /me a rule on trial judged: its rules only, no page load behind it.
            self.counts["get_lines"] += 1
            self.add_shadow(rec, proto)
            return
        self.counts["lines"] += 1
        p = self.proto[proto]
        p["lines"] += 1
        beh = rec["beh"]
        for key in ("r10", "r60"):
            if beh[key] is not None:
                self.hist[key][str(int(beh[key]))] += 1
        floors, hits = fires(beh)
        if floors is not False:
            self.counts["cadence_floor" if floors else "cadence_floor_edge"] += 1
            for key in ("cv", "mad", "ac"):
                if beh[key] is not None:
                    self.hist[key][f"{beh[key]:.2f}"] += 1
        for key, hit in hits.items():
            if hit is not False:
                self.counts[f"fire_{key}" if hit else f"fire_{key}_edge"] += 1
        if rec["seq"] != 1:
            return
        p["seq1"] += 1
        p["ws_late"] += rec["ws"] == "1l"
        self.prefixes[proto].add(rec["prefix"])
        self.seq1_by_prefix[rec["prefix"]] += 1
        for code in rec["codes"]:
            self.codes[proto][code] += 1
            self.code_prefixes[(proto, code)].add(rec["prefix"])
        self.ws_ping[rec["label"]][rec["ws_ping"]] += 1
        self.relay_leg[rec["label"]][rec["relay_leg"]] += 1
        self.ping_leg[rec["ws_ping"]][rec["relay_leg"]] += 1
        self.add_shadow(rec, proto)
        self.clock[rec["label"]][rec["clock"]] += 1
        self.icmp[rec["label"]][rec["icmp"]] += 1
        self.tls_own[rec["label"]][rec["tls_own"]] += 1
        self.tls_page[rec["label"]][rec["tls_page"]] += 1
        self.tls_cross[rec["tls_own"]][rec["tls_page"]] += 1
        if rec["anonymity"] == 0:
            self.tls_anon0["own"][rec["tls_own"]] += 1
            self.tls_anon0["page"][rec["tls_page"]] += 1
        for label in (rec["label"], "*"):
            self.ws_ping_prefixes[(label, rec["ws_ping"])].add(rec["prefix"])
            self.relay_leg_prefixes[(label, rec["relay_leg"])].add(rec["prefix"])
            self.clock_prefixes[(label, rec["clock"])].add(rec["prefix"])
            self.icmp_prefixes[(label, rec["icmp"])].add(rec["prefix"])
            self.tls_own_prefixes[(label, rec["tls_own"])].add(rec["prefix"])
            self.tls_page_prefixes[(label, rec["tls_page"])].add(rec["prefix"])
        if rec["hp"] is not None:
            loaded, total, trap, conflict = rec["hp"]
            full = total > 0 and loaded >= total
            p["hp_full" if full else "hp_zero" if loaded == 0 else "hp_partial"] += 1
            p["hp_t"] += trap
            p["hp_x"] += conflict
            if rec["ws"] == "0":
                p["ws0_hp_full" if full else "ws0_hp_not_full"] += 1

    def add_shadow(self, rec, proto):
        for rule, fired in rec["shadow"].items():
            keys = [f"{proto} {rule}"]
            if rec["get"]:
                keys.append(f"{proto} {rule} {rec['ua']}")
            for s in (self.shadow[keys[0]], *(self.shadow_ua[k] for k in keys[1:])):
                s["eligible"] += 1
                s["fires"] += fired
                if rec["action"] == "clean":
                    s["clean"] += 1
                    s["clean_fires"] += fired
            self.shadow_prefixes[(proto, rule)][rec["prefix"]] += 1
            if fired:
                self.shadow_fire_prefixes[(proto, rule)].add(rec["prefix"])

    def close_window(self):
        seq1 = sum(self.seq1_by_prefix.values())
        # A run of get=1 lines alone still saves its shadow counts.
        if seq1 or self.shadow_prefixes:
            self.windows.append(
                {
                    "to": self.last_ts,
                    "seq1": seq1,
                    "prefixes": len(self.seq1_by_prefix),
                    "top_prefix_share": round(max(self.seq1_by_prefix.values()) / seq1, 4) if seq1 else 0.0,
                    # Per shadow rule: [eligible, the largest one-prefix count of them]; no prefix.
                    "shadow": {
                        f"{proto} {rule}": [self.shadow[f"{proto} {rule}"]["eligible"], max(by_prefix.values())]
                        for (proto, rule), by_prefix in self.shadow_prefixes.items()
                    },
                }
            )


def read(lines, nets, since=0, need_ts=False):
    agg = Agg()
    for ts, message in entries(lines):
        rec = parse(message)
        if rec is None:
            relay = capture_relay(message)
            if relay is None or (need_ts and ts is None) or (ts is not None and ts <= since):
                continue
            if ts is not None:
                agg.last_ts = max(agg.last_ts, ts)
            agg.counts["capture_stats"] += 1
            agg.capture_relay.update(relay)
            continue
        if need_ts and ts is None:
            agg.counts["untimed"] += 1
            continue
        if ts is not None and ts <= since:
            agg.counts["seen_before"] += 1
            continue
        if ts is not None:
            # Own-traffic and legacy entries are counted too, so they are not read again.
            agg.last_ts = max(agg.last_ts, ts)
        if excluded(rec["prefix"], nets):
            agg.counts["excluded"] += 1
            continue
        if rec["legacy"] and not rec["get"]:
            agg.counts["legacy"] += 1
            continue
        agg.add(rec, ts)
    agg.close_window()
    return agg


def shadow_top_bound(agg, key):
    """At least the largest one-prefix share of `key`'s eligible verdicts over the runs: each
    prefix's count is at most the sum of every run's top count. None when runs saved without
    these counts left some eligible verdicts uncovered."""
    runs = [x["shadow"][key] for x in agg.windows if key in x.get("shadow", {})]
    covered = sum(eligible for eligible, _ in runs)
    if not covered or covered != agg.shadow[key]["eligible"]:
        return None
    return sum(top for _, top in runs) / covered


def deciles(hist):
    values = sorted((float(k), n) for k, n in hist.items())
    total = sum(n for _, n in values)
    if not total:
        return []
    out, seen, at = [], 0, 0
    for d in range(1, 10):
        rank = -(-d * total // 10)
        while seen + values[at][1] < rank:
            seen += values[at][1]
            at += 1
        out.append(values[at][0])
    return out


def count_where(hist, pred):
    return sum(n for k, n in hist.items() if pred(float(k)))


def fmt(values):
    return " ".join(f"{v:g}" for v in values) if values else "-"


def pct(n, d):
    return f"{100 * n / d:.1f}%" if d else "-"


def report(agg, title, with_prefixes, out=sys.stdout):
    w = out.write
    c = agg.counts
    w(f"== {title} ==\n")
    if agg.span:
        when = [datetime.datetime.fromtimestamp(t / 1e6, datetime.timezone.utc) for t in agg.span]
        w(f"from {when[0]:%Y-%m-%d %H:%M} to {when[1]:%Y-%m-%d %H:%M} UTC\n")
    w(
        f"lines {c['lines']}  get=1 (a GET /me a shadow rule judged) {c['get_lines']}"
        f"  legacy (no beh=, before the h1 fix) {c['legacy']}  own traffic {c['excluded']}"
        f"  already counted {c['seen_before']}  without a timestamp {c['untimed']}\n"
    )
    protos = [p for p in PROTOS if p in agg.proto] + sorted(set(agg.proto) - set(PROTOS))
    pre = (lambda p: str(len(agg.prefixes[p]))) if with_prefixes else (lambda p: "-")
    w("\nproto   lines   seq=1  prefixes  hp:full partial zero trap(t) conflict(x)  seq=1 ws=0: hp full / not full  ws=1l\n")
    for p in protos:
        s = agg.proto[p]
        w(
            f"{p:<6}{s['lines']:>7}{s['seq1']:>8}{pre(p):>10}  {s['hp_full']:>7}{s['hp_partial']:>8}{s['hp_zero']:>5}"
            f"{s['hp_t']:>8}{s['hp_x']:>12}  {s['ws0_hp_full']:>11} / {s['ws0_hp_not_full']:<12}{s['ws_late']:>5}\n"
        )
    w("\ncodes on seq=1 verdicts (each counted once per line)\n")
    for p in protos:
        seq1 = agg.proto[p]["seq1"]
        for code, n in sorted(agg.codes[p].items(), key=lambda kv: (-kv[1], kv[0])):
            prefixes = len(agg.code_prefixes[(p, code)]) if with_prefixes else "-"
            w(f"  {p:<4}{code:<44}{n:>7}  {pct(n, seq1):>7}  prefixes {prefixes}\n")
    for name, per_label, prefixes_of, about in (
        ("ws_ping", agg.ws_ping, agg.ws_ping_prefixes, "logged, 0 points"),
        ("relay_leg", agg.relay_leg, agg.relay_leg_prefixes, "network.relay_leg's range, ms"),
        ("clock", agg.clock, agg.clock_prefixes, "TCP timestamp clock; jiffies under a desktop Linux Chromium page is network.tcp_relay"),
        ("icmp", agg.icmp, agg.icmp_prefixes, "logged, 0 points"),
        ("tls_relay own", agg.tls_own, agg.tls_own_prefixes, "this connection's TLS reply timing, 0 points"),
        ("tls_relay page", agg.tls_page, agg.tls_page_prefixes, "the page's /ws TLS reply timing, 0 points"),
    ):
        w(f"\n{name} classes on seq=1 verdicts ({about}), all and per SYN label\n")
        total = collections.Counter()
        for counter in per_label.values():
            total.update(counter)
        labels = sorted(per_label.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))
        for label, counter in [("*", total)] + labels:
            seq1 = sum(counter.values())
            for cls, n in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])):
                prefixes = len(prefixes_of[(label, cls)]) if with_prefixes else "-"
                w(f"  {label:<14}{cls:<10}{n:>7}  {pct(n, seq1):>7}  prefixes {prefixes}\n")
    legs = sorted({leg for counter in agg.ping_leg.values() for leg in counter})
    if legs:
        w("\nws_ping x relay_leg on seq=1 verdicts\n")
        w("  " + "ws_ping".ljust(10) + "".join(f"{leg:>9}" for leg in legs) + "\n")
        for cls, counter in sorted(agg.ping_leg.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
            w("  " + cls.ljust(10) + "".join(f"{counter[leg]:>9}" for leg in legs) + "\n")
    pages = sorted({page for counter in agg.tls_cross.values() for page in counter})
    if pages:
        w("\ntls_relay own x page on seq=1 verdicts (own relay beside page near: a first-connection-only event)\n")
        w("  " + "own".ljust(16) + "".join(f"{page:>16}" for page in pages) + "\n")
        for own, counter in sorted(agg.tls_cross.items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
            w("  " + own.ljust(16) + "".join(f"{counter[page]:>16}" for page in pages) + "\n")
    for view in ("own", "page"):
        counter = agg.tls_anon0[view]
        if counter:
            seq1 = sum(counter.values())
            w(f"tls_relay {view} on seq=1 verdicts with anonymity 0 ({seq1}): ")
            w(", ".join(f"{cls} {n} ({pct(n, seq1)})" for cls, n in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))) + "\n")
    if c["capture_stats"] or agg.capture_relay:
        total = sum(agg.capture_relay.values())
        w(f"\ncapture_stats tls_relay (every TLS connection to 443 with a reply read; {c['capture_stats']} lines): ")
        w((", ".join(f"{cls} {n} ({pct(n, total)})" for cls, n in sorted(agg.capture_relay.items(), key=lambda kv: (-kv[1], kv[0]))) or "none") + "\n")
    w(
        f"\nshadow rules on seq=1 verdicts and get=1 lines (0 points); promotion needs >= {PROMOTE['eligible']} eligible per protocol,"
        f" no prefix above {PROMOTE['top_prefix']:.0%}, fires on < {PROMOTE['clean_fires']:.0%} of clean ones (each examined)\n"
    )
    for key in sorted(agg.shadow):
        s = agg.shadow[key]
        proto, rule = key.split(" ", 1)
        if with_prefixes:
            by_prefix = agg.shadow_prefixes[(proto, rule)]
            top = f"{max(by_prefix.values()) / s['eligible']:.1%}" if by_prefix and s["eligible"] else "-"
            fire_prefixes = len(agg.shadow_fire_prefixes[(proto, rule)])
        else:
            # Prefixes are not kept across runs: a bound from each run's top count.
            bound = shadow_top_bound(agg, key)
            top = f"<={bound:.1%}" if bound is not None else "-"
            fire_prefixes = "-"
        w(
            f"  {proto:<4}{rule:<24} eligible {s['eligible']:>6}  fires {s['fires']:>5} {pct(s['fires'], s['eligible']):>6}"
            f"  clean {s['clean']:>6} fires {s['clean_fires']:>5} {pct(s['clean_fires'], s['clean']):>6}"
            f"  top prefix {top}  fire prefixes {fire_prefixes}\n"
        )
    if agg.shadow_ua:
        w("  get=1 lines per the UA's engine family:\n")
    for key in sorted(agg.shadow_ua):
        s = agg.shadow_ua[key]
        proto, rule, ua = key.split(" ", 2)
        w(
            f"    {proto:<4}{rule:<22}{ua:<10} eligible {s['eligible']:>6}  fires {s['fires']:>5} {pct(s['fires'], s['eligible']):>6}"
            f"  clean {s['clean']:>6} fires {s['clean_fires']:>5} {pct(s['clean_fires'], s['clean']):>6}\n"
        )
    if agg.windows:
        top = max(x["top_prefix_share"] for x in agg.windows)
        w(f"\nruns {len(agg.windows)}; largest one-prefix share of a run's seq=1 verdicts: {top:.1%}\n")
    w(
        "\npage-load structure, not human cadence: a page token's series is its decoy burst plus /me posts.\n"
        "Never loosen the cadence floors (n>=10, s>=30, g>=1000) because of what this shows.\n"
    )
    w(
        "Values are logged rounded; '+N edge' counts lines whose logged value sits where the rounding\n"
        "could put the true one on either side (s30, g1000, a ratio printed at its threshold).\n"
    )
    def edge(key):
        return f"{c[key]} +{c[key + '_edge']} edge"

    w(f"lines meeting the cadence floors: {edge('cadence_floor')}\n")
    w(f"rule fires (cv or mad, or ac with cv < {AC_CV:g}): {edge('fire_rule')}\n")
    for key, limit in list(BELOW.items()) + list(ABOVE.items()):
        hist = agg.hist[key]
        if key in BELOW:
            near = count_where(hist, lambda v: limit <= v < limit * 1.25)
        else:
            near = count_where(hist, lambda v: limit * 0.75 < v <= limit)
        w(f"  {key:<4} deciles {fmt(deciles(hist))}  fires {edge('fire_' + key)}  within 25% of {limit:g}: {near}\n")
    for key, limit in RATES.items():
        hist = agg.hist[key]
        top = max((float(k) for k in hist), default=None)
        reach = count_where(hist, lambda v: v >= 0.75 * limit)
        w(f"  {key:<4} max {fmt([top] if top is not None else [])}  deciles {fmt(deciles(hist))}  >= 75% of {limit}: {reach}\n")


# `p0f_fp::tests::capture_stats_line_format`'s line, without its tls_relay=.
CAPTURE_STATS = (
    "capture_stats period_s=900 windows=88 degraded_windows=1 recv=200000 drop=300 drop_ppm=1500"
    " worst_window_drop_ppm=12000 hellos=1200 hellos_without_syn=3 tcp_me=40 tcp_me_exact=38"
    " last_window_age_s=none down=false"
)

# The features `web_service::tests::verdict_features_round_server_measurements` pins.
PINNED_FEATURES = "seq=2 hp=4/5t beh=n7,s7,g1134,cv2.20,mad1.00,ac-,r7/7 ws=0"


def self_test():
    head = "me_verdict ip_prefix={} score=1 action=allow anonymity=0 label=WINDOWS_OK proto={} codes={} udp=none udp6=none rtt_src=- tls_issues=- mods=- gated=0 live=0"
    pinned = head.format("203.0.113.0/24", "h2", "behavior.asset_honeypot") + " " + PINNED_FEATURES
    rec = parse(pinned)
    assert rec["seq"] == 2 and rec["hp"] == (4, 5, True, False) and rec["ws"] == "0", rec
    assert rec["beh"] == {"n": 7, "s": 7, "g": 1134, "cv": 2.2, "mad": 1.0, "ac": None, "r10": 7, "r60": 7}, rec
    legacy = head.format("198.51.100.0/24", "h1", "behavior.asset_honeypot")
    loopback = head.format("127.0.0.0/24", "h2", "") + " seq=1 hp=0/3 beh=n1,s0,g0,cv-,mad-,ac-,r1/1 ws=0"
    own = head.format("198.18.0.0/24", "h3", "") + " seq=1 hp=0/3 beh=n1,s0,g0,cv-,mad-,ac-,r1/1 ws=0"
    first = head.format("192.0.2.0/24", "h1", "network.datacenter") + " seq=1 hp=5/5x beh=n6,s3,g500,cv1.10,mad0.80,ac-,r6/6 ws=1"
    journal = head.format("2001:db8:7::/48", "h3", "behavior.decoy_trap,behavior.decoy_trap")
    journal = journal.replace("rtt_src=-", "rtt_src=- ws_ping=relay relay_leg=250-500 clock=jiffies icmp=leg_far")
    # The form `web_service::tests::me_verdict_line_names_the_tls_relay_classes` pins.
    journal = journal.replace(" tls_issues=", " tls_relay=relay_far/near tls_issues=")
    # The form `web_service::tests::me_verdict_line_names_the_shadow_rules` pins.
    journal = journal.replace("live=0", "live=0 shadow=decoy_no_pointer:1")
    journal += " seq=1 hp=2/3t beh=n12,s40,g3300,cv0.16,mad0.05,ac0.70,r80/190 ws=0"
    lines = [
        pinned,
        legacy,
        loopback,
        own,
        "risk_decision ip_prefix=192.0.2.0/24 bot_score=0 codes=",
        json.dumps({"__REALTIME_TIMESTAMP": "1761200000000000", "MESSAGE": first}),
        json.dumps({"__REALTIME_TIMESTAMP": "1761200005000000", "MESSAGE": journal}),
        json.dumps({"__REALTIME_TIMESTAMP": "1761200010000000", "MESSAGE": legacy}),
        json.dumps({"__REALTIME_TIMESTAMP": "1761200012000000", "MESSAGE": CAPTURE_STATS + " tls_relay=near:2,relay_far:1"}),
        json.dumps({"__REALTIME_TIMESTAMP": "1761200015000000", "MESSAGE": loopback}),
        CAPTURE_STATS + " tls_relay=none",
    ]
    nets = [ipaddress.ip_network(n) for n in LOOPBACK + ["198.18.0.0/24", "2001:db8:12::/48"]]
    agg = read(lines, nets)
    c = agg.counts
    assert (c["lines"], c["legacy"], c["excluded"]) == (3, 2, 3), c
    assert agg.proto["h3"]["seq1"] == 1 and agg.proto["h2"]["seq1"] == 0, agg.proto
    assert agg.codes["h3"] == {"behavior.decoy_trap": 1}, agg.codes
    assert agg.proto["h3"]["ws0_hp_not_full"] == 1 and agg.proto["h1"]["ws0_hp_full"] == 0, agg.proto
    assert (agg.proto["h1"]["hp_full"], agg.proto["h1"]["hp_x"], agg.proto["h3"]["hp_t"]) == (1, 1, 1)
    assert c["cadence_floor"] == 1 and agg.hist["mad"] == {"0.05": 1}, agg.hist
    # ws_ping and relay_leg classes of seq=1 verdicts per label; a line without one
    # counts as '-'.
    assert agg.ws_ping == {"WINDOWS_OK": {"relay": 1, "-": 1}}, agg.ws_ping
    assert agg.ws_ping_prefixes[("*", "relay")] == {"2001:db8:7::/48"}, agg.ws_ping_prefixes
    assert agg.relay_leg == {"WINDOWS_OK": {"250-500": 1, "-": 1}}, agg.relay_leg
    assert agg.relay_leg_prefixes[("WINDOWS_OK", "250-500")] == {"2001:db8:7::/48"}, agg.relay_leg_prefixes
    assert agg.ping_leg == {"relay": {"250-500": 1}, "-": {"-": 1}}, agg.ping_leg
    # A judged shadow rule counts on seq=1 lines; clean ones apart (head's action is not clean).
    assert parse(journal)["shadow"] == {"decoy_no_pointer": True} and parse(first)["shadow"] == {}
    assert agg.shadow == {"h3 decoy_no_pointer": {"eligible": 1, "fires": 1}}, agg.shadow
    trial = head.replace("action=allow", "action=clean").format("192.0.2.0/24", "h2", "") + " seq=1 hp=3/3 beh=n3,s1,g9,cv-,mad-,ac-,r3/3 ws=1"
    judged = [trial.replace("live=0", f"live=0 shadow=decoy_no_pointer:{bit}") for bit in (0, 0, 1)]
    shadowed = read(judged + [trial, judged[2].replace("seq=1", "seq=2")], nets)
    assert shadowed.shadow == {"h2 decoy_no_pointer": {"eligible": 3, "fires": 1, "clean": 3, "clean_fires": 1}}, shadowed.shadow
    assert shadowed.shadow_fire_prefixes[("h2", "decoy_no_pointer")] == {"192.0.2.0/24"}
    with open(os.devnull, "w") as quiet:
        report(shadowed, "shadow", True, quiet)
    # Across runs the largest one-prefix share is bounded by the runs' top counts (3 + 1 of 6),
    # saved as numbers: one run from one /24, one from three.
    assert shadowed.windows[0]["shadow"] == {"h2 decoy_no_pointer": [3, 3]}, shadowed.windows
    spread = read([line.replace("192.0.2.0", f"198.51.{i}.0") for i, line in enumerate(judged)], nets)
    totals = Agg.from_json(json.loads(json.dumps(shadowed.to_json())))
    totals.merge(spread)
    assert shadow_top_bound(totals, "h2 decoy_no_pointer") == 4 / 6
    out = io.StringIO()
    report(totals, "running totals", False, out)
    assert "top prefix <=66.7%  fire prefixes -" in out.getvalue(), out.getvalue()
    # A run saved without the counts leaves the bound unknown.
    del totals.windows[0]["shadow"]
    assert shadow_top_bound(totals, "h2 decoy_no_pointer") is None
    # A GET /me a rule judged, in the form `web_service::tests::me_verdict_line_names_the_shadow_rules`
    # pins: its shadow rules count, nothing else does, and it is no legacy line.
    gets = [
        head.format("192.0.2.0/24", "h2", "protocol.fetch_metadata").replace(" live=0", tail)
        for tail in (" live=0 shadow=page_then_me:1 get=1 ua=chromium", " live=0 shadow=page_then_me:0 get=1 ua=firefox")
    ]
    assert parse(gets[0])["get"] and parse(gets[0])["shadow"] == {"page_then_me": True}
    assert parse(gets[1])["ua"] == "firefox" and parse(trial)["ua"] == "-"
    assert not parse(trial)["get"]
    got = read(gets + [trial], nets)
    assert (got.counts["get_lines"], got.counts["lines"], got.counts["legacy"]) == (2, 1, 0), got.counts
    assert got.shadow == {"h2 page_then_me": {"eligible": 2, "fires": 1}}, got.shadow
    # ...and per engine family, get=1 lines only.
    assert got.shadow_ua == {
        "h2 page_then_me chromium": {"eligible": 1, "fires": 1},
        "h2 page_then_me firefox": {"eligible": 1, "fires": 0},
    }, got.shadow_ua
    kept = Agg.from_json(json.loads(json.dumps(got.to_json())))
    kept.merge(got)
    assert kept.shadow_ua["h2 page_then_me chromium"] == {"eligible": 2, "fires": 2}, kept.shadow_ua
    out = io.StringIO()
    report(kept, "get", False, out)
    assert "page_then_me          chromium   eligible      2  fires     2" in out.getvalue(), out.getvalue()
    assert got.proto["h2"]["seq1"] == 1 and not got.codes["h2"], got.codes
    # A run of get=1 lines alone still saves its shadow counts for the bound.
    alone = read(gets, nets)
    assert alone.windows == [
        {"to": 0, "seq1": 0, "prefixes": 0, "top_prefix_share": 0.0, "shadow": {"h2 page_then_me": [2, 2]}}
    ], alone.windows
    assert shadow_top_bound(alone, "h2 page_then_me") == 1.0
    with open(os.devnull, "w") as quiet:
        report(alone, "get", True, quiet)
    assert agg.clock == {"WINDOWS_OK": {"jiffies": 1, "-": 1}}, agg.clock
    assert agg.clock_prefixes[("*", "jiffies")] == {"2001:db8:7::/48"}, agg.clock_prefixes
    assert agg.icmp == {"WINDOWS_OK": {"leg_far": 1, "-": 1}}, agg.icmp
    assert agg.icmp_prefixes[("WINDOWS_OK", "leg_far")] == {"2001:db8:7::/48"}, agg.icmp_prefixes
    # Both TLS reply classes per label (a line without them is -/-), crossed, and on the
    # anonymity-0 verdicts; the capture_stats counters summed (none adds nothing).
    assert agg.tls_own == {"WINDOWS_OK": {"relay_far": 1, "-": 1}}, agg.tls_own
    assert agg.tls_page == {"WINDOWS_OK": {"near": 1, "-": 1}}, agg.tls_page
    assert agg.tls_own_prefixes[("*", "relay_far")] == {"2001:db8:7::/48"}, agg.tls_own_prefixes
    assert agg.tls_cross == {"relay_far": {"near": 1}, "-": {"-": 1}}, agg.tls_cross
    assert agg.tls_anon0 == {"own": {"relay_far": 1, "-": 1}, "page": {"near": 1, "-": 1}}, agg.tls_anon0
    assert agg.capture_relay == {"near": 2, "relay_far": 1} and c["capture_stats"] == 2, agg.capture_relay
    assert capture_relay(CAPTURE_STATS) == {} and capture_relay(journal) is None
    near = head.format("192.0.2.0/24", "h2", "").replace("label=WINDOWS_OK", "label=UNIX_OK")
    near = near.replace("rtt_src=-", "rtt_src=- ws_ping=near") + " seq=1 hp=3/3 beh=n3,s1,g9,cv-,mad-,ac-,r3/3 ws=1"
    again = near.replace("seq=1", "seq=2")
    # Timed while the server fell behind.
    late = near.replace("192.0.2.0", "198.51.100.0").replace(" ws=1", " ws=1l")
    pinged = read([near, again, late, again.replace(" ws=1", " ws=1l")], nets)
    assert pinged.ws_ping == {"UNIX_OK": {"near": 2}}, pinged.ws_ping
    assert pinged.proto["h2"]["ws_late"] == 1 and agg.proto["h3"]["ws_late"] == 0, pinged.proto
    assert len(pinged.ws_ping_prefixes[("UNIX_OK", "near")]) == 2, pinged.ws_ping_prefixes
    assert pinged.relay_leg == {"UNIX_OK": {"-": 2}} and pinged.ping_leg == {"near": {"-": 2}}, pinged.ping_leg
    with open(os.devnull, "w") as quiet:
        report(pinged, "ws_ping", True, quiet)
    crossed = io.StringIO()
    report(agg, "crossed", True, crossed)
    assert "ws_ping x relay_leg" in crossed.getvalue(), crossed.getvalue()
    clocks = crossed.getvalue().split("clock classes")[1].split("\n\n")[0].splitlines()
    assert ["*", "jiffies", "1", "50.0%", "prefixes", "1"] in [l.split() for l in clocks], clocks
    rows = [line.split() for line in crossed.getvalue().split("ws_ping x relay_leg")[1].splitlines()[1:4]]
    assert rows[0] == ["ws_ping", "-", "250-500"], rows
    assert ["relay", "0", "1"] in rows and ["-", "1", "0"] in rows, rows
    tls = crossed.getvalue().split("tls_relay own x page")[1].splitlines()[1:4]
    assert [l.split() for l in tls] == [["own", "-", "near"], ["-", "1", "0"], ["relay_far", "0", "1"]], tls
    assert "capture_stats tls_relay (every TLS connection to 443 with a reply read; 2 lines): near 2 (66.7%), relay_far 1 (33.3%)" in crossed.getvalue()
    # The journal line fires on mad, and on ac because its cv is under 0.35 as well.
    assert [c[f"fire_{k}"] for k in ("cv", "mad", "ac", "rule")] == [0, 1, 1, 1], c
    edges = read(
        [
            head.format("192.0.2.0/24", "h2", "") + " seq=1 hp=3/3 beh=n12,s40,g3300,cv0.50,mad0.40,ac0.70,r12/12 ws=1",
            head.format("192.0.2.0/24", "h2", "") + " seq=1 hp=3/3 beh=n12,s30,g1000,cv0.15,mad0.40,ac-,r12/12 ws=1",
        ],
        nets,
    ).counts
    assert edges["fire_ac"] == edges["fire_rule"] == edges["fire_ac_edge"] == 0, edges
    assert (edges["cadence_floor"], edges["cadence_floor_edge"]) == (1, 1), edges
    assert edges["fire_cv_edge"] == edges["fire_rule_edge"] == 1 and edges["fire_cv"] == 0, edges
    assert count_where(agg.hist["cv"], lambda v: 0.15 <= v < 0.1875) == 1
    assert count_where(agg.hist["r60"], lambda v: v >= 180) == 1
    assert deciles({"1": 9, "5": 1}) == [1.0] * 9 and deciles({"2": 1})[-1] == 2.0
    with tempfile.TemporaryDirectory() as tmp:
        state = os.path.join(tmp, "state.json")
        with open(os.devnull, "w") as quiet:
            runs = [run_state(lines, nets, state, quiet) for _ in range(2)]
        assert (runs[0].counts["lines"], runs[0].counts["untimed"]) == (2, 4), runs[0].counts
        # Own-traffic and legacy entries newer than the last counted line are not read twice.
        assert (runs[1].counts["lines"], runs[1].counts["seen_before"]) == (0, 4), runs[1].counts
        assert runs[1].counts["legacy"] == runs[1].counts["excluded"] == 0, runs[1].counts
        with open(state) as f:
            text = f.read()
        saved = Agg.from_json(json.loads(text))
        assert saved.counts["lines"] == 2 and saved.proto["h3"]["seq1"] == 1, saved.counts
        assert saved.ws_ping == {"WINDOWS_OK": {"relay": 1, "-": 1}}, saved.ws_ping
        assert saved.relay_leg == {"WINDOWS_OK": {"250-500": 1, "-": 1}}, saved.relay_leg
        assert saved.ping_leg == {"relay": {"250-500": 1}, "-": {"-": 1}}, saved.ping_leg
        assert saved.shadow == {"h3 decoy_no_pointer": {"eligible": 1, "fires": 1}}, saved.shadow
        assert saved.clock == {"WINDOWS_OK": {"jiffies": 1, "-": 1}}, saved.clock
        assert saved.icmp == {"WINDOWS_OK": {"leg_far": 1, "-": 1}}, saved.icmp
        assert saved.tls_cross == {"relay_far": {"near": 1}, "-": {"-": 1}}, saved.tls_cross
        assert saved.tls_anon0["page"] == {"near": 1, "-": 1}, saved.tls_anon0
        # Read once though both runs saw it; the untimed one is not read with --state.
        assert saved.capture_relay == {"near": 2, "relay_far": 1}, saved.capture_relay
        assert saved.counts["legacy"] == saved.counts["excluded"] == 1, saved.counts
        assert not set(RUN_ONLY) & set(saved.counts), saved.counts
        assert saved.last_ts == 1761200015000000 and len(saved.windows) == 1, saved.windows
        assert saved.windows[0]["top_prefix_share"] == 0.5, saved.windows
        assert saved.windows[0]["shadow"] == {"h3 decoy_no_pointer": [1, 1]}, saved.windows
        assert "/24" not in text and "/48" not in text and "me_verdict" not in text, text
        # A state without relay_leg=, clock=, icmp= and tls_relay= loads, those
        # counted as empty.
        old = json.loads(text)
        del old["relay_leg"], old["ping_leg"], old["clock"], old["icmp"]
        for key in ("tls_own", "tls_page", "tls_cross", "tls_anon0", "capture_relay"):
            del old[key]
        with open(state, "w") as f:
            json.dump(old, f)
        before = Agg.from_json(old)
        assert before.relay_leg == {} and before.ping_leg == {}, before.relay_leg
        assert before.clock == {} and before.icmp == {}, before.clock
        assert before.tls_own == {} and before.capture_relay == {}, before.tls_own
        with open(os.devnull, "w") as quiet:
            run_state([json.dumps({"__REALTIME_TIMESTAMP": "1761200020000000", "MESSAGE": journal})], nets, state, quiet)
        with open(state) as f:
            resumed = Agg.from_json(json.load(f))
        assert resumed.relay_leg == {"WINDOWS_OK": {"250-500": 1}}, resumed.relay_leg
        assert resumed.ws_ping == {"WINDOWS_OK": {"relay": 2, "-": 1}}, resumed.ws_ping
        assert resumed.clock == {"WINDOWS_OK": {"jiffies": 1}}, resumed.clock
        assert resumed.tls_own == {"WINDOWS_OK": {"relay_far": 1}}, resumed.tls_own
    print("verdict_telemetry self-test: ok")


def run_state(lines, nets, path, out):
    try:
        with open(path) as f:
            state = Agg.from_json(json.load(f))
    except FileNotFoundError:
        state = Agg()
    window = read(lines, nets, since=state.last_ts, need_ts=True)
    report(window, "this run", True, out)
    state.merge(window)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state.to_json(), f, sort_keys=True)
    os.replace(tmp, path)
    out.write("\n")
    report(state, f"running totals ({path})", False, out)
    return window


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", metavar="FILE", help="add this run to running totals in FILE")
    ap.add_argument("--exclude-prefix", action="append", default=[], metavar="CIDR", help="also leave out this network")
    ap.add_argument("--no-default-excludes", action="store_true", help="keep loopback and this host's own prefixes")
    ap.add_argument("--self-test", action="store_true", help="check the parser and the state file, then exit")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    nets = [] if args.no_default_excludes else LOOPBACK + own_prefixes()
    nets = [ipaddress.ip_network(n, strict=False) for n in nets + args.exclude_prefix]
    if args.state:
        run_state(sys.stdin, nets, args.state, sys.stdout)
    else:
        report(read(sys.stdin, nets), "me_verdict features", True)


if __name__ == "__main__":
    main()
