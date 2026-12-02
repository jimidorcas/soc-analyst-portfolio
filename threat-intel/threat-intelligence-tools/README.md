# Threat Intelligence & Indicator Enrichment Workflow

**Platform:** TryHackMe – *Threat Intelligence Tools*  
**Tools Used:** UrlScan.io, Abuse.ch (ThreatFox, SSL Blacklist, URLhaus, Feodo Tracker), PhishTool, Cisco Talos Intelligence, VirusTotal  
**MITRE ATT&CK Techniques:** T1566.001 (Phishing: Spearphishing Attachment), T1566.002 (Phishing: Spearphishing Link), T1071.001 (Application Layer Protocol: Web Protocols), T1583.003 (Acquire Infrastructure: Virtual Private Server)

---

## 1. Executive Summary
This investigation demonstrates an end-to-end Tier 1 SOC threat intelligence enrichment workflow across malicious domains, botnet command-and-control (C2) servers, TLS fingerprints, spoofed phishing headers, and weaponized attachments. Using open-source threat intelligence platforms alongside PhishTool and VirusTotal, suspicious indicators extracted from multiple phishing samples were correlated with known malware families (`Mirai/Katana`, `TrickBot`, and `Dridex`) and hosting infrastructure.

> **Analyst Workflow Note:** Because the isolated lab environment restricted outbound browser access to modern cloud analysis portals, raw `.eml` artifacts were exported from Mozilla Thunderbird and analyzed on a dedicated host triage browser via **PhishTool**, **Cisco Talos Intelligence**, and **VirusTotal**.

---

## 2. Web & Infrastructure Enrichment (`UrlScan.io`)
Querying **`etekno[.]xyz`** (previously observed as a spoofed `Return-Path` relay domain) on **UrlScan.io** exposed its underlying hosting infrastructure and transaction history without directly visiting the live domain.

* **Primary Resolved IP & ASN:** `93[.]89[.]226[.]17` (`AS51557` – `TR-ISIMTESCIL-20201202 Isimtescil Bilisim A.S.`, Turkey)
* **Behavioral Footprint:** Recorded 26 HTTP transactions across 3 IPs in 2 countries, confirming active registrar/parking behavior on a 6-year-old domain.

![UrlScan.io Domain Enrichment for etekno.xyz](screenshots/01-urlscan-domain-enrichment.jpg)

---

## 3. Malware & Botnet C2 Correlation (`Abuse.ch` Suite)
Using the **Abuse.ch** intelligence feeds allowed rapid mapping of network sockets, TLS fingerprints, and hosting ASNs to active threat campaigns:

* **ThreatFox (`212[.]192[.]246[.]30:5555`):** Identified as an active botnet C2 endpoint associated with **`Mirai`** (alias **`Katana`**) hosted on `AS44559` (`ITHOSTLINE`).
* **SSL Blacklist (`JA3: 51c64c77e60f3980eea90869b68c58a8`):** Matched TLS client hello fingerprint traffic to **`Dridex`** malware communications.
* **URLhaus (`AS14061`):** Linked high-volume malware payload distribution infrastructure to **`DIGITALOCEAN-ASN`**.
* **Feodo Tracker (`178[.]134[.]47[.]166`):** Confirmed as a **`TrickBot`** botnet C2 server operating over TCP port `443` from `178-134-47-166.dsl.utg.ge` (`AS35805 SILKNET-AS`, **Georgia**).

![ThreatFox Botnet C2 Lookup](screenshots/02-threatfox-botnet-ioc.heic)
![Feodo Tracker TrickBot C2 Lookup](screenshots/03-feodotracker-c2.jpg)

---

## 4. Phishing Header & IP Reputation Analysis (`PhishTool` & `Cisco Talos`)
Uploading **`Email1.eml`** into **PhishTool** reconstructed the email's delivery path and exposed brand impersonation indicators:

* **Impersonated Brand:** **LinkedIn** (`Subject: You have 5 new message`, display name `Patrick Cook`)
* **Sender & Recipient:** Spoofed notification sent from `darkabutla@sc500[.]whpservers[.]com` to `cabbagecare@hotsmail[.]com`
* **Originating IP & Transmission Path:** Traced across **4 relay hops** originating from **`204[.]93[.]183[.]11`** (`://whpservers.com`) through Microsoft Exchange Online protection servers (`://outlook.com`).
* **Cisco Talos IP Lookup (`204[.]93[.]183[.]11`):** Identified network owner as **`DEFT.COM`** (Chicago, US) with ARIN WHOIS customer reassignment to **`Complete Web Reviews`** (`C05082466`) and neutral/unestablished web reputation—typical of compromised shared hosting infrastructure.

![PhishTool Email Details and Spoofed Lure](screenshots/04-phishtool-email-details.jpg)
![PhishTool 4-Hop Transmission Timeline](screenshots/05-phishtool-transmission-hops.jpg)
![Cisco Talos IP Reputation Lookup](screenshots/06-talos-ip-reputation.jpg)

---

## 5. Phishing Triage Scenarios (`Email2.eml` & `Email3.eml`)
Applying the combined enrichment workflow to two additional SOC escalation tickets confirmed malicious payload delivery:

* **Scenario 1 (`Email2.eml`):** Identified targeted recipient `chris.lyons@supercarshop[.]com` and pivoted via attachment hash to **VirusTotal**, confirming initial malware submission dating back to **2020**.
* **Scenario 2 (`Email3.eml`):** Inspected a typosquatted QuickBooks invoice lure (`quickbooks@notification[.]inttuit[.]com`) carrying a weaponized Excel attachment (**`Sales_Receipt 5606.xls`**, `82.5 KB`). VirusTotal flagged the sample malicious across **31/59** security engines under the **`Dridex`** (`trojan.dridex/x97m`) banking trojan family.

![VirusTotal Detection for Email3.eml Dridex Attachment](screenshots/07-virustotal-email3-dridex.jpg)

---

## 6. Summary of Indicators of Compromise (IoCs)

| Indicator Type | Defanged Value | Intelligence Source & Context |
| :--- | :--- | :--- |
| **Domain / IP** | `etekno[.]xyz` (`93[.]89[.]226[.]17`) | UrlScan.io – Hosted on `AS51557` (`TR-ISIMTESCIL`) |
| **Botnet C2 Socket** | `212[.]192[.]246[.]30:5555` | ThreatFox – `Mirai` / `Katana` botnet C2 (`AS44559`) |
| **Botnet C2 IP** | `178[.]134[.]47[.]166` | Feodo Tracker – `TrickBot` C2 on port `443` (`AS35805`, Georgia) |
| **TLS JA3 Hash** | `51c64c77e60f3980eea90869b68c58a8` | SSL Blacklist – Associated with `Dridex` C2 traffic |
| **Phishing Relay IP** | `204[.]93[.]183[.]11` | PhishTool & Cisco Talos – Owner `DEFT.COM` / Customer `Complete Web Reviews` |
| **Spoofed Sender** | `quickbooks@notification[.]inttuit[.]com` | Typosquatted Intuit domain delivering `Sales_Receipt 5606.xls` (`Dridex`) |

---

## 7. Defensive & Remediation Recommendations
1. **Perimeter & SIEM Blocklists:** Ingest the verified botnet C2 IPs (`212[.]192[.]246[.]30`, `178[.]134[.]47[.]166`) and JA3 fingerprint (`51c64c77e60f3980eea90869b68c58a8`) into firewall, IDS/IPS, and SIEM threat feeds to alert on outbound C2 beaconing.
2. **Macro & Office Attachment Hardening:** Block legacy `.xls` files containing XLM/VBA macros (`trojan.dridex/x97m`) at the email gateway and enforce Microsoft Attack Surface Reduction (ASR) rules preventing Office applications from spawning child processes.
3. **Lookalike Domain Monitoring:** Add typosquatted sender domains (`inttuit[.]com`, `whpservers[.]com`) to email gateway quarantine rules and enforce strict DMARC alignment (`p=reject`).
