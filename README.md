# 🛡️ Network Traffic Analyser

A hands-on packet capture and analysis project that captures live network traffic, dissects it at the protocol level, and **automatically detects suspicious ports and traffic anomalies**. These are the core skills of a SOC analyst and network security engineer.

Built with **tcpdump, Wireshark/TShark, Nmap, Python and Scapy**.

📄 **Full project report:** [PDF](docs/report/Network_Traffic_Analyser_Project_Report.pdf) · [Word](docs/report/Network_Traffic_Analyser_Project_Report.docx)

![Analyser output](docs/images/analyzer_output.png)

---

## ✨ What it does

`traffic_analyzer.py` reads a `.pcap`/`.pcapng` file or sniffs a live interface, then:

| Module | Detects | How |
|---|---|---|
| Protocol statistics | Protocol mix, top talkers, top ports, traffic timeline | Packet and byte counts per protocol, host and second |
| Port-scan detection | Nmap SYN / half-open scans | One source sending SYNs to 20+ distinct ports, with RST replies |
| Service enumeration | `nmap -sV` fingerprinting | Repeated banner probes to 3+ ports in the same second |
| Suspicious ports | Telnet, FTP, SMB, RDP, 4444, 6667, 31337 … | Matched against a list of 15 high-risk ports |
| Brute force | Password-guessing bursts | 10+ new login connections to one service within 60 s |
| C2 beaconing | Malware "heartbeat" call-backs | Near-constant interval between connections (low jitter) |
| Cleartext credentials | HTTP forms, FTP USER/PASS, Telnet, Basic auth | Payload pattern matching (passwords are masked in output) |
| DNS tunnelling | Data exfiltration over DNS | Long, high-entropy subdomain labels (Shannon entropy) |
| ICMP sweeps | Host discovery | Echo requests to many hosts |

Outputs: `report.txt`, `alerts.csv`, `summary.json` and 5 charts.

---

## 📊 Results from the lab capture

A 53-second capture of **3,935 real packets** containing normal HTTPS/DNS traffic and six simulated attacks. The analyser raised **14 alerts** and detected all six attacks.

| # | Finding | Severity |
|---|---|---|
| 1 | TCP SYN port scan: 1,027 ports probed in under 1 s, 1,038 RST replies | 🔴 High |
| 2 | Service version enumeration leaked `vsftpd 3.0.3`, `Python BaseHTTP 0.6` | 🟠 Medium |
| 3 | Cleartext HTTP login credentials (`POST /login`) | 🔴 High |
| 4 | Cleartext FTP `USER` / `PASS` | 🔴 High |
| 5 | Telnet brute force: 25 login attempts in about 0.05 s | 🔴 High |
| 6 | C2-style beaconing to port 4444 every **2.00 s (0% jitter)** | 🔴 High |
| 7 | DNS-tunnelling queries: 48-char labels, entropy 4.41 bits/char | 🟠 Medium |
| 8 | Exposed high-risk services (23, 21, 3306, 4444) | 🟠 Medium |

<p>
<img src="docs/images/chart_timeline.png" width="49%">
<img src="docs/images/chart_ports.png" width="49%">
</p>
<p>
<img src="docs/images/chart_protocols.png" width="49%">
<img src="docs/images/chart_beacon.png" width="49%">
</p>

### Evidence

| Port scan on the wire | Passwords in cleartext |
|---|---|
| ![SYN scan](docs/images/syn_scan_packets.png) | ![Credentials](docs/images/cleartext_credentials.png) |
| **C2 beacon every 2 s** | **DNS tunnelling indicators** |
| ![Beaconing](docs/images/beaconing.png) | ![DNS](docs/images/dns_tunnelling.png) |

### MITRE ATT&CK mapping
`T1046` Network Service Discovery · `T1110` Brute Force · `T1040` Network Sniffing · `T1552` Unsecured Credentials · `T1071` Application Layer Protocol · `T1571` Non-Standard Port · `T1071.004` DNS / `T1048` Exfiltration Over Alternative Protocol

---

## 🚀 Quick start

```bash
git clone https://github.com/abineshb0413-coder/network-traffic-analyser.git
cd network-traffic-analyser
sudo apt install -y tcpdump tshark wireshark nmap dnsutils netcat-openbsd
pip install -r requirements.txt      # or: sudo apt install python3-scapy python3-matplotlib

# Analyse the included capture
python3 scripts/traffic_analyzer.py -r capture/lab_capture.pcap -o output/

# Live mode: sniff 2,000 packets, save them, then analyse them
sudo python3 scripts/traffic_analyzer.py -i eth0 -c 2000 -o live_output/
```

### Reproduce the full lab (Kali / Ubuntu)

```bash
sudo python3 scripts/lab_services.py 600 &                              # vulnerable target on 127.0.0.1
sudo tcpdump -i any -nn -s 0 -w capture/my_capture.pcap not port 22 &  # start capture
sudo ./scripts/generate_traffic.sh                                      # 6 traffic phases, about 50 s
sudo pkill -INT tcpdump
python3 scripts/traffic_analyzer.py -r capture/my_capture.pcap -o output/
```

The traffic generator runs six phases: (1) normal DNS + HTTPS, (2) cleartext HTTP/FTP/Telnet logins, (3) ICMP + Nmap SYN and version scans, (4) Telnet brute force, (5) C2-style beaconing to port 4444, (6) DNS-tunnelling-style queries.

### Wireshark filters used during investigation

| Hunt | Display filter |
|---|---|
| SYN scan | `tcp.flags.syn==1 && tcp.flags.ack==0` |
| Closed-port replies | `tcp.flags.reset==1` |
| Credentials | `http.request.method=="POST"` · `ftp` → Follow TCP Stream |
| Beaconing | `tcp.dstport==4444 && tcp.flags.syn==1` |
| DNS tunnelling | `dns.qry.name.len > 40` |

---

## 📁 Repository layout

```
scripts/
  traffic_analyzer.py    # the analyser (pcap or live)
  lab_services.py        # fake vulnerable services on 127.0.0.1
  generate_traffic.sh    # normal + malicious traffic generator
capture/lab_capture.pcap # sample capture (open it in Wireshark)
output/                  # sample analyser results + Nmap output
docs/images/             # charts and evidence screenshots
docs/report/             # full project report (PDF + Word)
```

## 🧠 Skills demonstrated
Packet capture (tcpdump, BPF filters) · protocol analysis (Wireshark/TShark) · reconnaissance detection · cleartext-protocol risk · behavioural detection (beaconing, DNS entropy) · Python/Scapy tooling · reducing false positives · MITRE ATT&CK mapping · security reporting

## ⚠️ Ethics
All attack simulations target **127.0.0.1 only**. The credentials in the sample capture are fake. Only capture or scan networks you own or are explicitly authorised to test.
