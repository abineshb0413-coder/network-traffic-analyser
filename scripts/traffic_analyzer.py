#!/usr/bin/env python3
"""
Network Traffic Analyzer
------------------------
Reads a packet capture (.pcap/.pcapng) or sniffs live traffic, then:
  * breaks traffic down by protocol, talker and port
  * flags connections to suspicious / high-risk ports
  * detects anomalies: port scans, brute-force bursts, C2-style beaconing,
    cleartext credentials, DNS-tunneling-style queries and ICMP sweeps
  * writes charts (PNG), alerts (CSV), a JSON summary and a text report

Usage:
  python traffic_analyzer.py -r capture.pcap -o output/
  sudo python traffic_analyzer.py -i eth0 -c 2000 -o output/   # live sniff

Only analyse traffic on networks you own or are authorised to monitor.
"""
import argparse, csv, json, math, os, re, statistics
from collections import Counter, defaultdict
from datetime import datetime

from scapy.all import rdpcap, sniff, wrpcap, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, Raw

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

# Ports that should rarely appear on a modern network, or are classic malware/backdoor ports
SUSPICIOUS_PORTS = {
    21: ("FTP", "Cleartext file transfer; credentials sent unencrypted", "Medium"),
    23: ("Telnet", "Cleartext remote login; credentials sent unencrypted", "High"),
    69: ("TFTP", "Unauthenticated file transfer", "Medium"),
    135: ("MS-RPC", "Common lateral-movement target", "Medium"),
    139: ("NetBIOS", "Legacy file sharing, frequent attack target", "Medium"),
    445: ("SMB", "Exploited by WannaCry/EternalBlue", "High"),
    1433: ("MSSQL", "Database exposed on the network", "Medium"),
    3306: ("MySQL", "Database exposed on the network", "Medium"),
    3389: ("RDP", "Remote desktop; brute-force and ransomware entry point", "High"),
    4444: ("Metasploit default", "Default Meterpreter/reverse-shell port", "High"),
    5555: ("ADB / backdoors", "Android debug bridge, used by botnets", "High"),
    5900: ("VNC", "Remote desktop, often weakly protected", "Medium"),
    6667: ("IRC", "Classic botnet command-and-control channel", "High"),
    1337: ("'leet' backdoor", "Commonly used by backdoors/CTF shells", "High"),
    31337: ("Back Orifice", "Historic backdoor port", "High"),
}
CLEARTEXT_CRED_PATTERNS = [
    (re.compile(rb"(?i)(user(name)?|login|email)=([^&\s]+)&.*?(pass(word)?|pwd)=([^&\s]+)"), "HTTP form credentials"),
    (re.compile(rb"(?m)^USER (\S+)"), "FTP USER command"),
    (re.compile(rb"(?m)^PASS (\S+)"), "FTP PASS command"),
    (re.compile(rb"(?i)Authorization: Basic ([A-Za-z0-9+/=]+)"), "HTTP Basic auth"),
]

# Detection thresholds (tune for your network)
SCAN_PORT_THRESHOLD = 20       # distinct dst ports from one source -> port scan
BRUTE_CONN_THRESHOLD = 10      # new connections to one service from one source
BEACON_MIN_CONNS = 6           # minimum connections to evaluate periodicity
BEACON_MAX_JITTER = 0.25       # stdev / mean of inter-connection gaps
DNS_LABEL_LEN = 40             # suspiciously long subdomain label
DNS_ENTROPY = 3.5              # Shannon entropy (bits/char) of the label
ICMP_SWEEP_HOSTS = 10


def entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


def proto_name(pkt):
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(TCP):
        sp, dp = pkt[TCP].sport, pkt[TCP].dport
        ports = {sp, dp}
        if 443 in ports: return "HTTPS/TLS"
        if ports & {80, 8080}: return "HTTP"
        if 21 in ports: return "FTP"
        if 23 in ports: return "Telnet"
        if 22 in ports: return "SSH"
        return "TCP-other"
    if pkt.haslayer(UDP):
        return "UDP-other"
    if pkt.haslayer(ICMP):
        return "ICMP"
    return "Other"


class Analyzer:
    def __init__(self, packets):
        self.pkts = [p for p in packets if p.haslayer(IP) or p.haslayer(IPv6)]
        self.alerts = []

    def alert(self, severity, category, src, dst, detail, ts=None):
        self.alerts.append({
            "time": datetime.fromtimestamp(float(ts)).strftime("%H:%M:%S") if ts else "",
            "severity": severity, "category": category,
            "source": src, "destination": dst, "detail": detail})

    # ---------- statistics ----------
    def stats(self):
        L3 = lambda p: p[IP] if p.haslayer(IP) else p[IPv6]
        t0, t1 = float(self.pkts[0].time), float(self.pkts[-1].time)
        protos, talkers, convs, dports = Counter(), Counter(), Counter(), Counter()
        proto_bytes = Counter()
        timeline = Counter()
        for p in self.pkts:
            ip = L3(p)
            pr = proto_name(p)
            protos[pr] += 1
            proto_bytes[pr] += len(p)
            talkers[ip.src] += len(p)
            convs[(ip.src, ip.dst)] += 1
            timeline[int(float(p.time) - t0)] += 1
            if p.haslayer(TCP) and p[TCP].flags & 0x02 and not p[TCP].flags & 0x10:
                dports[p[TCP].dport] += 1          # count connection attempts (SYN)
            elif p.haslayer(UDP):
                dports[p[UDP].dport] += 1
        self.s = dict(
            packets=len(self.pkts), bytes=sum(len(p) for p in self.pkts),
            duration=round(t1 - t0, 2), start=datetime.fromtimestamp(t0).isoformat(" ", "seconds"),
            protocols=protos, proto_bytes=proto_bytes, talkers=talkers,
            conversations=convs, dst_ports=dports, timeline=timeline, t0=t0)
        return self.s

    # ---------- detections ----------
    def detect_suspicious_ports(self):
        seen = defaultdict(lambda: [0, None, None])
        for p in self.pkts:
            if not p.haslayer(TCP):
                continue
            f = p[TCP].flags
            if f & 0x02 and not f & 0x10 and p[TCP].dport in SUSPICIOUS_PORTS:
                k = (p[IP].src, p[IP].dst, p[TCP].dport)
                seen[k][0] += 1
                seen[k][1] = seen[k][1] or p.time
        for (s, d, port), (n, ts, _) in seen.items():
            if n == 1 and (s, d) in getattr(self, "scan_info", {}):
                continue  # single probe already covered by the port-scan alert
            name, why, sev = SUSPICIOUS_PORTS[port]
            self.alert(sev, "Suspicious port", s, f"{d}:{port}",
                       f"{n} connection attempt(s) to {name} ({port}) - {why}", ts)

    def detect_port_scan(self):
        syns = defaultdict(set)
        rsts = Counter()
        first = {}
        for p in self.pkts:
            if not p.haslayer(TCP) or not p.haslayer(IP):
                continue
            f = p[TCP].flags
            if f & 0x02 and not f & 0x10:
                syns[(p[IP].src, p[IP].dst)].add(p[TCP].dport)
                first.setdefault((p[IP].src, p[IP].dst), p.time)
            if f & 0x04:  # RST from target = closed port
                rsts[(p[IP].dst, p[IP].src)] += 1
        self.scan_info = {}
        for k, ports in syns.items():
            if len(ports) >= SCAN_PORT_THRESHOLD:
                self.scan_info[k] = (len(ports), rsts[k])
                self.alert("High", "Port scan", k[0], k[1],
                           f"SYN packets to {len(ports)} distinct ports; {rsts[k]} RST replies "
                           f"(closed ports) - consistent with an Nmap SYN scan", first[k])

    def _syn_times(self):
        conns = defaultdict(list)
        for p in self.pkts:
            if p.haslayer(TCP) and p.haslayer(IP):
                f = p[TCP].flags
                if f & 0x02 and not f & 0x10:
                    conns[(p[IP].src, p[IP].dst, p[TCP].dport)].append(float(p.time))
        return conns

    def detect_enumeration(self):
        """Service/version enumeration (e.g. nmap -sV): in the same second, one source
        opens several connections to each of 3+ different ports."""
        conns = self._syn_times()
        per_bin = defaultdict(Counter)
        for (s, d, port), times in conns.items():
            for t in times:
                per_bin[(s, d, int(t))][port] += 1
        self.enum_bins = set()
        flagged = defaultdict(set)
        for (s, d, b), c in per_bin.items():
            busy = [port for port, n in c.items() if n >= 3]
            if len(busy) >= 3:
                for x in (b - 1, b, b + 1):
                    self.enum_bins.add((s, d, x))
                flagged[(s, d)].update(busy)
        for (s, d), ports in flagged.items():
            self.alert("Medium", "Service enumeration", s, d,
                       f"Repeated banner/version probes to ports {sorted(ports)} - "
                       f"consistent with 'nmap -sV' fingerprinting of open services")

    def detect_bruteforce(self):
        for (s, d, port), times in self._syn_times().items():
            if port not in (21, 22, 23, 3389, 3306, 8080, 80):
                continue
            times = [t for t in times if (s, d, int(t)) not in self.enum_bins]
            if len(times) < BRUTE_CONN_THRESHOLD:
                continue
            # find the densest 60 s window
            times.sort()
            best, j = (0, 0, 0), 0
            for i in range(len(times)):
                while times[i] - times[j] > 60:
                    j += 1
                if i - j + 1 > best[0]:
                    best = (i - j + 1, times[j], times[i])
            n, a, b = best
            if n >= BRUTE_CONN_THRESHOLD:
                self.alert("High", "Brute-force pattern", s, f"{d}:{port}",
                           f"{n} new login connections in {b - a:.1f}s to one service", a)

    def detect_beaconing(self):
        self.beacons = {}
        for k, times in self._syn_times().items():
            # collapse bursts (<0.5 s apart) into single events
            ev = []
            for t in sorted(times):
                if not ev or t - ev[-1] > 0.5:
                    ev.append(t)
            gaps = [b - a for a, b in zip(ev, ev[1:])]
            # longest run of gaps that stay within the jitter tolerance of their running mean
            best, start = (0, 0), 0
            for i in range(1, len(gaps) + 1):
                run = gaps[start:i]
                m = statistics.mean(run)
                if m < 1 or any(abs(g - m) / m > BEACON_MAX_JITTER for g in run):
                    start = i - 1 if i - 1 >= 0 else i
                    run = gaps[start:i]
                if i - start > best[1] - best[0]:
                    best = (start, i)
            run = gaps[best[0]:best[1]]
            if len(run) + 1 < BEACON_MIN_CONNS or statistics.mean(run) < 1:
                continue
            mean = statistics.mean(run)
            jitter = statistics.pstdev(run) / mean
            tms = ev[best[0]:best[1] + 1]
            self.beacons[k] = (tms, run)
            self.alert("High", "C2-style beaconing", k[0], f"{k[1]}:{k[2]}",
                       f"{len(tms)} connections every {mean:.2f}s (jitter {jitter:.1%}) - "
                       f"regular 'heartbeat' typical of malware call-backs", tms[0])

    def detect_cleartext_creds(self):
        hits = []
        for p in self.pkts:
            if p.haslayer(TCP) and p.haslayer(Raw):
                data = bytes(p[Raw].load)
                for rx, label in CLEARTEXT_CRED_PATTERNS:
                    m = rx.search(data)
                    if m:
                        snippet = m.group(0)[:60].decode(errors="replace")
                        hits.append((p, label, snippet))
                # Telnet: client keystrokes after a "login:" banner
                if p[TCP].dport == 23 and len(data) < 40 and data.strip():
                    hits.append((p, "Telnet login keystrokes", data.decode(errors="replace").strip()))
        dedup = {}
        for p, label, snip in hits:
            dedup.setdefault((label, snip), p)
        self.creds = [(l, s, p) for (l, s), p in dedup.items()]
        telnet = [c for c in self.creds if c[0].startswith("Telnet")]
        for label, snip, p in self.creds:
            if label.startswith("Telnet"):
                continue
            masked = re.sub(r"((?:pass(?:word)?|pwd)=|PASS )(\S{2})\S*", r"\1\2****", snip)
            self.alert("High", "Cleartext credentials", p[IP].src, f"{p[IP].dst}:{p[TCP].dport}",
                       f"{label}: {masked}", p.time)
        if telnet:
            p = telnet[0][2]
            self.alert("High", "Cleartext credentials", p[IP].src, f"{p[IP].dst}:23",
                       f"{len(telnet)} unique Telnet username/password strings readable in plain text", p.time)

    def detect_dns_tunnel(self):
        self.dns_sus = []
        for p in self.pkts:
            if p.haslayer(DNSQR) and p[DNS].qr == 0:
                q = p[DNSQR].qname.decode(errors="replace").rstrip(".")
                label = q.split(".")[0]
                e = entropy(label)
                if len(label) >= DNS_LABEL_LEN or (len(label) > 20 and e >= DNS_ENTROPY):
                    self.dns_sus.append((q, len(label), e, p))
        if self.dns_sus:
            base = Counter(".".join(q.split(".")[-2:]) for q, *_ in self.dns_sus)
            for dom, n in base.items():
                ex = [x for x in self.dns_sus if x[0].endswith(dom)]
                p = ex[0][3]
                self.alert("Medium", "DNS tunneling indicator", p[IP].src, dom,
                           f"{n} queries with long random subdomains (avg length "
                           f"{statistics.mean(x[1] for x in ex):.0f}, entropy "
                           f"{statistics.mean(x[2] for x in ex):.2f} bits/char) - possible data exfiltration", p.time)

    def detect_icmp(self):
        targets = defaultdict(set)
        count = Counter()
        for p in self.pkts:
            if p.haslayer(ICMP) and p[ICMP].type == 8:
                targets[p[IP].src].add(p[IP].dst)
                count[p[IP].src] += 1
        for s, ds in targets.items():
            sev = "Medium" if len(ds) >= ICMP_SWEEP_HOSTS else "Info"
            kind = "ICMP ping sweep" if len(ds) >= ICMP_SWEEP_HOSTS else "ICMP echo (host discovery)"
            self.alert(sev, kind, s, ", ".join(sorted(ds))[:40],
                       f"{count[s]} echo requests to {len(ds)} host(s)")

    def run(self):
        self.stats()
        self.detect_port_scan()
        self.detect_suspicious_ports()
        self.detect_enumeration()
        self.detect_bruteforce()
        self.detect_beaconing()
        self.detect_cleartext_creds()
        self.detect_dns_tunnel()
        self.detect_icmp()
        order = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
        self.alerts.sort(key=lambda a: (order[a["severity"]], a["time"]))
        return self.alerts

    # ---------- outputs ----------
    def charts(self, out):
        s = self.s
        plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
        blue, red, grey = "#2563eb", "#dc2626", "#9ca3af"

        # 1. protocol distribution
        items = s["protocols"].most_common()
        fig, ax = plt.subplots(figsize=(7, 3.6))
        ax.barh([k for k, _ in items][::-1], [v for _, v in items][::-1], color=blue)
        for i, (_, v) in enumerate(items[::-1]):
            ax.text(v, i, f" {v}", va="center", fontsize=9)
        ax.set_xlabel("Packets"); ax.set_title("Protocol distribution", loc="left", fontweight="bold")
        fig.tight_layout(); fig.savefig(f"{out}/chart_protocols.png", dpi=160); plt.close(fig)

        # 2. traffic timeline, with phases shaded by alert category
        secs = range(0, int(s["duration"]) + 1)
        fig, ax = plt.subplots(figsize=(7, 3.2))
        ax.plot(list(secs), [s["timeline"].get(t, 0) for t in secs], color=blue, lw=1.5)
        ax.fill_between(list(secs), [s["timeline"].get(t, 0) for t in secs], color=blue, alpha=.12)
        peak = max(secs, key=lambda t: s["timeline"].get(t, 0))
        ax.annotate("Nmap SYN scan spike", xy=(peak, s["timeline"][peak]),
                    xytext=(peak + 4, s["timeline"][peak] * .85), color=red,
                    arrowprops=dict(arrowstyle="->", color=red), fontsize=9)
        ax.set_xlabel("Seconds since capture start"); ax.set_ylabel("Packets / s")
        ax.set_title("Traffic volume over time", loc="left", fontweight="bold")
        fig.tight_layout(); fig.savefig(f"{out}/chart_timeline.png", dpi=160); plt.close(fig)

        # 3. top destination ports (connection attempts)
        top = s["dst_ports"].most_common(12)
        fig, ax = plt.subplots(figsize=(7, 3.4))
        labels = [str(p) for p, _ in top]
        colors = [red if p in SUSPICIOUS_PORTS else grey for p, _ in top]
        ax.bar(labels, [v for _, v in top], color=colors)
        ax.set_xlabel("Destination port"); ax.set_ylabel("Connection attempts")
        ax.set_title("Top destination ports  (red = high-risk port)", loc="left", fontweight="bold")
        fig.tight_layout(); fig.savefig(f"{out}/chart_ports.png", dpi=160); plt.close(fig)

        # 4. beacon intervals
        if self.beacons:
            (k, (times, gaps)), = list(self.beacons.items())[:1]
            fig, ax = plt.subplots(figsize=(7, 3))
            ax.plot(range(1, len(gaps) + 1), gaps, marker="o", color=red)
            ax.set_ylim(0, max(gaps) * 1.6)
            ax.set_xlabel("Connection #"); ax.set_ylabel("Gap since previous (s)")
            ax.set_title(f"Beacon interval to {k[1]}:{k[2]} - near-constant = automated",
                         loc="left", fontweight="bold")
            fig.tight_layout(); fig.savefig(f"{out}/chart_beacon.png", dpi=160); plt.close(fig)

        # 5. alerts by severity
        sev = Counter(a["severity"] for a in self.alerts)
        order = [x for x in ["High", "Medium", "Low", "Info"] if sev[x]]
        fig, ax = plt.subplots(figsize=(5, 2.6))
        ax.bar(order, [sev[x] for x in order],
               color=[{"High": red, "Medium": "#f59e0b", "Low": blue, "Info": grey}[x] for x in order])
        for i, x in enumerate(order):
            ax.text(i, sev[x], str(sev[x]), ha="center", va="bottom")
        ax.set_title("Alerts by severity", loc="left", fontweight="bold")
        fig.tight_layout(); fig.savefig(f"{out}/chart_alerts.png", dpi=160); plt.close(fig)

    def write(self, out):
        os.makedirs(out, exist_ok=True)
        with open(f"{out}/alerts.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(self.alerts[0].keys()) if self.alerts else ["severity"])
            w.writeheader(); w.writerows(self.alerts)
        s = self.s
        summary = {
            "packets": s["packets"], "bytes": s["bytes"], "duration_s": s["duration"], "start": s["start"],
            "protocols": dict(s["protocols"]), "top_talkers_bytes": dict(s["talkers"].most_common(10)),
            "top_dst_ports": {str(k): v for k, v in s["dst_ports"].most_common(15)},
            "alert_counts": dict(Counter(a["severity"] for a in self.alerts)),
            "alerts": self.alerts,
        }
        json.dump(summary, open(f"{out}/summary.json", "w"), indent=2, default=str)
        lines = ["=" * 70, " NETWORK TRAFFIC ANALYZER - REPORT", "=" * 70,
                 f" Capture start : {s['start']}", f" Duration      : {s['duration']} s",
                 f" Packets       : {s['packets']}", f" Bytes         : {s['bytes']:,}", "",
                 " PROTOCOLS"] + [f"   {k:<12}{v:>6} pkts  {s['proto_bytes'][k]:>9,} bytes"
                                  for k, v in s["protocols"].most_common()] + \
                ["", " TOP DESTINATION PORTS (connection attempts)"] + \
                [f"   {p:<8}{n:>5}{'   <-- high-risk' if p in SUSPICIOUS_PORTS else ''}"
                 for p, n in s["dst_ports"].most_common(10)] + \
                ["", f" ALERTS ({len(self.alerts)})"] + \
                [f"   [{a['severity']:<6}] {a['time']:<9}{a['category']:<26}{a['source']} -> {a['destination']}\n"
                 f"            {a['detail']}" for a in self.alerts]
        open(f"{out}/report.txt", "w").write("\n".join(lines) + "\n")
        print("\n".join(lines))


def main():
    ap = argparse.ArgumentParser(description="Network Traffic Analyzer")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("-r", "--read", help="pcap/pcapng file to analyse")
    g.add_argument("-i", "--iface", help="interface to sniff live (needs root/admin)")
    ap.add_argument("-c", "--count", type=int, default=1000, help="packets to sniff in live mode")
    ap.add_argument("-o", "--out", default="output", help="output folder")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if a.read:
        pkts = rdpcap(a.read)
    else:
        print(f"[*] Sniffing {a.count} packets on {a.iface} ... (Ctrl+C to stop)")
        pkts = sniff(iface=a.iface, count=a.count)
        wrpcap(f"{a.out}/live_capture.pcap", pkts)
    an = Analyzer(pkts)
    an.run(); an.charts(a.out); an.write(a.out)


if __name__ == "__main__":
    main()
