# Network Threat Hunting & PCAP Forensics with Brim (Zeek + Suricata)

**Platform:** TryHackMe — *Brim*  
**Focus Areas:** Large-Scale PCAP Analysis, Zeek Log Correlation, ZQL Threat Hunting, Suricata IDS Alert Triage, C2 Beaconing (`Cobalt Strike` / `IcedID`), and Cryptomining Detection (`MITRE T1496`)  
**Tools Used:** Brim, Zeek, Suricata IDS, ZQL (Zed Query Language)

---

## Executive Summary

A hands-on network forensics and threat-hunting investigation utilizing **Brim** to convert raw packet captures (`.pcap` / `.pcapng`) into structured **Zeek** telemetry and **Suricata** IDS alerts. Across multiple progressive capture pools, I authored **ZQL (Zed Query Language)** queries to extract suspicious file hashes, correlate IDS signatures, trace **Cobalt Strike** and **IcedID** Command-and-Control (C2) infrastructure, and quantify unauthorized **Cryptomining** (`MITRE ATT&CK T1496` / `TA0040`) network flows.

---

## Investigation Findings & Threat Hunting Walkthrough

### 1. Baseline Zeek Telemetry & Suricata Alert Correlation (`sample.pcap` & `task4-sample-b.pcap`)
* **Protocol & Stats Inspection:** Audited `dns` (`C_INTERNET`), `ntp` (`duration: 0.005s`), and `stats` (`reassem_tcp_size: 540`) records to establish baseline Zeek log schemas.
* **File Extraction & GeoIP Scoping:** Queried Zeek's `files` logs (`filename!=null`) to uncover a hidden-text image artifact (`cat01_with_hidden_text.gif`) along with its MD5/SHA1 hashes, and aggregated `conn` GeoIP fields across `Chicago` and `San Jose`.
* **Suricata IDS Triage:** Filtered `event_type=="alert"` to isolate a cleartext HTTP password transmission flagged under `"Potential Corporate Privacy Violation"` (`alert.signature_id: 2012887`).

![Brim File Activity and Hash Extraction](debrief/01-brim-file-activity-extraction.jpg)
![Brim Suricata Privacy Violation Alert](debrief/02-brim-suricata-privacy-alert.jpg)

---

### 2. Malware C2 Infrastructure Hunting (`task6-malware-c2.pcap`)
* **Payload Delivery Identification:** Pivoting into Zeek HTTP logs (`_path=="http"`) revealed compromised internal host `10.22.5.47` executing an HTTP `GET` request to external IP `104.168.44.45` to download executable payload **`4564.exe`** (`/download/4564.exe`).
* **HTTPS C2 Beaconing Volume:** Aggregating connection logs (`_path=="conn" id.resp_h==104.168.44.45 id.resp_p==443 | count()`) confirmed **`328`** encrypted C2 sessions over port `443`.
* **Secondary C2 Discovery:** Grouping Suricata signatures (`event_type=="alert" | count() by alert.signature`) confirmed **Cobalt Strike** SSL certificate anomalies alongside a secondary **`IcedID`** banking trojan C2 channel (`ET MALWARE Win32/IcedID Request Cookie`).

![Brim HTTP Payload Download 4564.exe](debrief/03-brim-c2-http-payload-download.jpg)
![Brim Cobalt Strike and IcedID Suricata Signatures](debrief/04-brim-c2-suricata-signatures.jpg)

---

### 3. Cryptomining & IRC Botnet Investigation (`task7-crypto-mine.pcapng`)
* **Non-Standard Port & IRC C2 Hunting:** Audited high-port connection spikes on port `19999` (`22` connections) and port `6666` (`40` connections), confirming **`irc`** C2 protocol usage via `_path=="conn" id.resp_p==6666 | count() by service`.
* **Mining Pool Flow Quantification:** Isolated external mining pool communications to `101.201.172.235:8888` from internal host `192.168.1.100`, measuring **`3,729` total bytes** transferred (`141` `orig_bytes` + `3,588` `resp_bytes`) under **MITRE ATT&CK Impact (`TA0040`) — Resource Hijacking (`T1496`)**.

![Brim IRC C2 Traffic on Port 6666](debrief/05-brim-cryptomining-irc-c2.jpg)
![Brim Cryptomining Pool Connection Bytes](debrief/06-brim-cryptomining-pool-bytes.jpg)

---

## Indicators of Compromise (IOCs) & Hunt Summary

| Capture Pool | Threat Category | Key Indicators & Findings | MITRE ATT&CK |
| :--- | :--- | :--- | :--- |
| **`task4-sample-b.pcap`** | Cleartext Credential Exposure | `cat01_with_hidden_text.gif`, Suricata SID `2012887` (`Potential Corporate Privacy Violation`) | `T1040` (Network Sniffing) |
| **`task6-malware-c2.pcap`** | Cobalt Strike & IcedID C2 | C2 IP `104[.]168[.]44[.]45`, Payload `4564.exe`, `328` HTTPS (`443`) C2 sessions, secondary **`IcedID`** C2 | `T1071.001` (Web Protocols) |
| **`task7-crypto-mine.pcapng`** | Cryptomining & IRC Botnet | Internal Host `192.168.1.100` → Pool `101[.]201[.]172[.]235:8888` (`3,729` bytes), `irc` over port `6666` (`40` conns) | `TA0040` / `T1496` (Resource Hijacking) |

---

## Remediation & Defensive Recommendations

- C2 & Mining Pool Blocking: Block 104[.]168[.]44[.]45 and 101[.]201[.]172[.]235 at the perimeter firewall and egress proxy, and enforce strict egress filtering blocking outbound IRC (port 6666) and unauthorized mining stratum ports (8888, 19999).
- Endpoint Containment: Immediately isolate internal hosts 10.22.5.47 (Cobalt Strike / IcedID) and 192.168.1.100 (Cryptominer) for memory/disk forensics and clean reimaging.
- Protocol Hardening: Enforce HTTPS/TLS across all internal and external authentication portals to eliminate cleartext credential exposure (SID 2012887).

---

## ZQL (Zed Query Language) Reference Queries

```zql
# 1. Extract non-null transferred filenames and hashes from Zeek files log
filename!=null | cut _path, tx_hosts, rx_hosts, conn_uids, mime_type, filename, md5, sha1

# 2. Identify HTTP payload downloads and C2 URIs
_path=="http" | cut ts, id.orig_h, id.resp_h, method, host, uri

# 3. Count encrypted HTTPS C2 connections to a suspected C2 server
_path=="conn" id.resp_h==104.168.44.45 id.resp_p==443 | count()

# 4. Aggregate Suricata IDS alert signatures across a capture
event_type=="alert" | count() by alert.signature

# 5. Identify application-layer service running on non-standard C2 ports
_path=="conn" id.resp_p==6666 | count() by service
