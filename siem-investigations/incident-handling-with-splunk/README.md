# End-to-End Incident Handling & Kill Chain Reconstruction in Splunk (BOTSv1)

**Platform:** TryHackMe — *Incident Handling with Splunk* (Splunk Boss of the SOC v1)  
**Focus Areas:** Cyber Kill Chain Reconstruction, IDS/Firewall Correlation (`Suricata`, `FortiGate UTM`), Web Brute-Force Analysis, Endpoint Forensics (`Sysmon`), and Threat Intelligence Pivoting (`VirusTotal`)  
**Tools Used:** Splunk Enterprise (SPL), Suricata IDS, Sysmon, FortiGate UTM, VirusTotal OSINT

---

## Executive Summary

An end-to-end SIEM incident investigation reconstructing a multi-stage intrusion against Wayne Enterprises' web server (`imreallynotbatman.com` / `192.168.250.70`). By correlating network packet captures (`stream:http`, `stream:dns`), IDS alerts (`Suricata`), firewall telemetry (`FortiGate UTM`), host process logs (`Sysmon`), and external Passive DNS intelligence, the investigation mapped the complete attack lifecycle—from initial Acunetix scanning and Joomla credential brute-forcing to web shell execution (`3791.exe`), Dynamic DNS C2 beaconing, and website defacement by the `P01s0n1vy` threat group.

---

## NIST Incident Response (IR) Lifecycle Mapping

| IR Phase | Investigation Actions & Defensive Controls |
| :--- | :--- |
| **1. Preparation** | Established multi-layer SIEM visibility across `192.168.250.70` (`imreallynotbatman.com`), ingesting perimeter IDS/firewall alerts (`Suricata`, `FortiGate UTM`), network streams (`stream:http`, `stream:dns`), and endpoint process telemetry (`Sysmon`). |
| **2. Detection & Analysis** | Correlated `Acunetix` and `CVE-2014-6271` probes (`40.80.148.42`), isolated a 411-password Joomla brute force (`23.22.63.114`) via response-byte variance (`1,061` vs. `856` bytes), traced `3791.exe` execution under `NT AUTHORITY\IUSR`, and linked Dynamic DNS C2 (`prankglassinebracket[.]jumpingcrab[.]com`) and defacement traffic to `P01s0n1vy` OSINT infrastructure. |
| **3. Containment, Eradication & Recovery** | Quarantined `192.168.250.70` onto a remediation VLAN, blocked `23.22.63.114` and `40.80.148.42`, sinkholed `prankglassinebracket[.]jumpingcrab[.]com`, removed `3791.exe` and `poisonivy-is-coming-for-you-batman.jpeg`, rotated `admin` credentials, patched `CVE-2014-6271`, and restored from verified clean backups. |
| **4. Post-Incident Activity** | Deployed Splunk correlation alerts for HTTP `POST` response-size anomalies and `NT AUTHORITY\IUSR` child process execution, enforced MFA on `/joomla/administrator/`, and added pre-staged `P01s0n1vy` typosquatted domains to DNS/email blocklists. |

---

## Kill Chain Analysis & Investigation Findings

### 1. Reconnaissance Phase
* **Target Asset Identification:** Isolated `imreallynotbatman.com` hosted on internal web server **`192.168.250.70`**, running the **`Joomla`** Content Management System (`/joomla/administrator/index.php`).
* **Scanner & Exploit Probing:** Aggregating Suricata alerts (`index=botsv1 imreallynotbatman.com src=40.80.148.42 sourcetype=suricata | stats count by alert.signature`) confirmed automated vulnerability scanning via **`Acunetix`** (`ET SCAN Acunetix`) alongside Shellshock exploitation probes (**`CVE-2014-6271`**).

![Suricata Acunetix & CVE-2014-6271 Alerts](screenshots/01-splunk-suricata-cve-recon.jpg)

---

### 2. Exploitation Phase
* **Credential Brute-Force Attack:** Source IP **`23.22.63.114`** executed `412` automated `POST` login attempts against `/joomla/administrator/index.php` targeting username **`admin`** (`411` unique passwords tested).
* **Response-Size Anomaly & Secondary Login:** Extracting `passwd` values from `form_data` and sorting by response `bytes` revealed that failed attempts consistently returned `852–857` bytes, whereas password **`batman`** returned **`1,061` bytes**—and was immediately used by a secondary attacker IP (**`40.80.148.42`**) to authenticate into the Joomla admin console.

![Splunk Joomla Brute-Force Response Size Anomaly](screenshots/02-splunk-joomla-bruteforce-success.jpg)

---

### 3. Installation Phase
* **Malicious Binary Execution:** Pivoting to Sysmon process creation logs (`index=botsv1 "3791.exe" sourcetype="XmlWinEventLog" EventCode=1`) confirmed that the attacker uploaded and executed **`3791.exe`** inside `C:\inetpub\wwwroot\joomla\` under the IIS web service account **`NT AUTHORITY\IUSR`**.
* **Hash Attribution:** Extracted MD5 hash **`AAE3F5A29535E6ABCC2C2754D12A5AF0`**, which cross-referenced in VirusTotal to alternate filename **`ab.exe`**.

![Sysmon 3791.exe Process Execution](screenshots/03-splunk-sysmon-3791-execution.jpg)

---

### 4. Action on Objectives & Command and Control (C2)
* **Website Defacement:** HTTP stream and Suricata fileinfo logs confirmed the upload of defacement image **`poisonivy-is-coming-for-you-batman.jpeg`** from `23.22.63.114` to `192.168.250.70`.
* **Perimeter Firewall Correlation:** Querying `FortiGate UTM` logs (`index=botsv1 sourcetype=fortigate_utm 40.80.148.42 sql | table _time, srcip, dstip, attack`) confirmed blocked SQL injection attempts matching signature **`HTTP.URI.SQL.Injection`**.
* **Dynamic DNS C2 Beaconing:** Outbound DNS query logs (`index=botsv1 sourcetype=stream:dns src_ip="192.168.250.70" | stats count by query`) revealed C2 resolution to Dynamic DNS domain **`https://jumpingcrab.com`**.

![Website Defacement & C2 Hostname](screenshots/04-splunk-website-defacement.jpg)
![FortiGate UTM SQL Injection Signature](screenshots/05-splunk-fortigate-sqli-utm.jpg)

---

### 5. Weaponization & Delivery Phase (OSINT Attribution)
* **Pre-Staged Typosquatted Infrastructure:** Pivoting on **`23.22.63.114`** in VirusTotal Passive DNS uncovered five typosquatted domains pre-staged by the `P01s0n1vy` group (`waynecorinc.com`, `wanecorpinc.com`, `wynecorpinc.com`, `wayneorpinc.com`, `wayncorpinc.com`), tied via historical WHOIS records to registrant email **`lillian.rose@po1s0n1vy.com`**.
* **Delivery Malware Attribution:** Cross-referencing the campaign's Hybrid Analysis sample (`9709473ab351387aab9e816eff3910b9f28a7a70202e250ed46dba8f820f34a8`) in VirusTotal identified MD5 **`c99131e0169171935c5ac32615ed6261`** under masqueraded screensaver filename **`MirandaTateScreensaver.scr.exe`**.

![OSINT Passive DNS Typosquatted Domains](screenshots/06-osint-p01s0n1vy-passive-dns.jpg)
![VirusTotal Malware Attribution](screenshots/07-osint-virustotal-malware-hash.jpg)

---

## Indicators of Compromise (IOCs) & Kill Chain Summary

| Kill Chain Stage | Indicator / Artifact | Value |
| :--- | :--- | :--- |
| **Reconnaissance** | Target Web Server / CMS | `imreallynotbatman[.]com` (`192.168.250.70`) / `Joomla` |
| **Reconnaissance** | Scanning IP / Tool / CVE | `40[.]80[.]148[.]42` / `Acunetix` / `CVE-2014-6271` |
| **Exploitation** | Brute-Force IP / Target URI | `23[.]22[.]63[.]114` / `/joomla/administrator/index.php` |
| **Exploitation** | Compromised Credentials | `admin` : `batman` (`411` unique passwords tested) |
| **Installation** | Web Shell Binary / User | `3791.exe` (`ab.exe`) / `NT AUTHORITY\IUSR` |
| **Installation** | Web Shell MD5 Hash | `AAE3F5A29535E6ABCC2C2754D12A5AF0` |
| **Action on Objectives** | Defacement Artifact / Firewall Sig | `poisonivy-is-coming-for-you-batman.jpeg` / `HTTP.URI.SQL.Injection` |
| **Command & Control** | Dynamic DNS C2 FQDN | `prankglassinebracket[.]jumpingcrab[.]com` |
| **Weaponization** | Pre-Staged IP & WHOIS Email | `23[.]22[.]63[.]114` / `lillian[.]rose@po1s0n1vy[.]com` |
| **Delivery** | APT Malware Name & MD5 Hash | `MirandaTateScreensaver.scr.exe` / `c99131e0169171935c5ac32615ed6261` |

---

## Splunk SPL Detection Queries

```spl
# 1. Aggregate Suricata IDS signatures from scanning IP
index=botsv1 imreallynotbatman.com src=40.80.148.42 sourcetype=suricata | stats count by alert.signature

# 2. Detect successful brute-force login via HTTP response size anomaly
index=botsv1 imreallynotbatman.com sourcetype=stream:http http_method=POST uri="/joomla/administrator/index.php" | rex field=form_data "passwd=(?<password>[^&]+)" | stats count, values(src_ip) as IPs by password, bytes | sort - num(bytes)

# 3. Pivot to Sysmon process creation for uploaded web shell
index=botsv1 "3791.exe" sourcetype="XmlWinEventLog" EventCode=1

# 4. Correlate FortiGate UTM SQL injection signatures
index=botsv1 sourcetype=fortigate_utm 40.80.148.42 sql | table _time, srcip, dstip, attack

# 5. Identify outbound Dynamic DNS C2 queries from compromised server
index=botsv1 sourcetype=stream:dns src_ip="192.168.250.70" | stats count by query
```

---

## Remediation & Defensive Recommendations
* **Immediate Containment:** Block attacker IPs (`23.22.63.114` and `40.80.148.42`) and sinkhole Dynamic DNS domain `https://jumpingcrab.com` at the perimeter firewall and DNS resolver.
* **Host Eradication & Credential Reset:** Isolate `192.168.250.70`, remove `3791.exe` and `poisonivy-is-coming-for-you-batman.jpeg` from `C:\inetpub\wwwroot\joomla\`, patch Joomla and underlying web server components against `CVE-2014-6271`, and enforce strong password policies + MFA on `/joomla/administrator/`.
* **Detection Engineering:** Implement Splunk correlation alerts triggering on high-volume HTTP `POST` bursts followed by response-size variance (`status=303` / elevated `bytes`) and unexpected child process execution under `NT AUTHORITY\IUSR`.
