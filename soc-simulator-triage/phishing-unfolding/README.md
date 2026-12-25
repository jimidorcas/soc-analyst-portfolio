# Live SOC Alert Triage & Multi-Stage Phishing Investigation (Phishing Unfolding)

**Platform:** TryHackMe — *SOC Simulator (Phishing Unfolding)*  
**Focus Areas:** Live Alert Queue Prioritization, False Positive Noise Reduction, Executive Spear-Phishing (Whaling), PowerShell C2 (`powercat`), DNS Data Exfiltration, and Incident Escalation Reporting  
**Tools Used:** Splunk Enterprise (SPL), Sysmon Telemetry, Email/Proxy Logs, `TryDetectThis`

---

## Executive Summary

A live, time-bound Tier 1 SOC triage simulation analyzing an active multi-stage phishing intrusion targeting **TryHatMe** (`tryhatme.com`). Operating inside a realistic SOC alert queue with SLA timers, I triaged incoming email, process, and network alerts—separating benign Windows system noise (`False Positives`) from an active executive compromise (`True Positives`) involving CEO **Michael Ascot** (`michael.ascot@tryhatme.com`, workstation `win-3450`), a `powercat` reverse shell over `ngrok`, and Base64-encoded DNS data exfiltration (`haz4rdw4re.io`).

---

## Triage Workflow & Investigation Findings

### 1. Initial Queue Triage & Outbound Scam Verification (`Alert ID 1000`)
* **Alert Triage:** Investigated an inbound advance-fee scam email from `eileen@trendymillineryco.me` targeting shared inbox `support@tryhatme.com` (*"Inheritance Alert: Unknown Billionaire Relative Left You Their Hat Fortunes"*).
* **Splunk Pivot:** Rather than closing the alert as routine spam, querying `index=* "trendymillineryco.me"` revealed an outbound email from `support@tryhatme.com` to `lucie@trendymillineryco.me`, confirming active interaction with the external scam domain and warranting **True Positive** escalation.

![Splunk Email Interaction Triage](debrief/01-splunk-email-interaction-triage.jpg)

---

### 2. Executive Spear-Phishing & False Positive Filtering (`IDs 1005, 1010–1013, 1035`)
* **CEO Whaling Lure (`ID 1005`):** Triaged a high-urgency invoice lure (`"FINAL NOTICE: Overdue Payment - Account Suspension Imminent"`) sent from lookalike domain `john@hatmakereurope.xyz` to CEO `michael.ascot@tryhatme.com` (`win-3450`) carrying archive attachment `ImportantInvoice-Febrary.zip`. Escalated immediately as a **True Positive** for mailbox purge and domain blocking.
* **Benign System & Spam Filtering:** Rapidly closed routine Windows service alerts—such as `services.exe` spawning `WUDFHost.exe` (`win-3455`) and `svchost.exe -k wsappx -p` (`win-3459`, `IDs 1010–1013`)—alongside harmless promotional spam (`josephine@gmail.com`, `ID 1035`) as **False Positives** (`No Escalation`).

![Executive Whaling Case Report](debrief/02-simulator-whaling-case-report.jpg)
![Benign Windows Service False Positive Closure](debrief/03-simulator-benign-fp-closure.jpg)

---

### 3. Post-Exploitation Correlation: Remote Share, Reverse Shell & DNS Exfiltration (`win-3450`)
When a burst of `Medium` and `High` severity process alerts fired on `win-3450`, pivoting into a single chronological Splunk timeline reconstructed the complete post-exploitation chain:
1. **Lure Execution (`20:06:00`):** Sysmon `EventCode=1` confirmed `OUTLOOK.EXE` opened `"Important: Pending Invoice!.eml"` from Michael Ascot's Outlook cache (`C:\Users\michael.ascot\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\`).
2. **Remote Payload Staging (`IDs 1022, 1024`):** PowerShell executed `net.exe` from `C:\Users\michael.ascot\downloads\` to mount a remote network drive (`Z:`) and subsequently unmount it (`net.exe use Z: /delete`).
3. **Interactive Reverse Shell (`20:21:31`):** PowerShell downloaded `powercat.ps1` from GitHub (`https://githubusercontent.com`) and launched a reverse shell to C2 tunnel **`2.tcp.ngrok.io:18282`**.
4. **Base64 DNS Exfiltration (`IDs 1025–1034`):** PowerShell repeatedly spawned `nslookup.exe` from `C:\Users\michael.ascot\downloads\exfiltration\`, exfiltrating Base64-encoded ZIP chunks (`UEsDBBQ...` / `ClientPortfolio`) via DNS subdomain queries to **`haz4rdw4re.io`**.

![Splunk Outlook Initial Execution Timeline](debrief/04-splunk-outlook-initial-execution.jpg)
![Splunk Powercat Reverse Shell Telemetry](debrief/05-splunk-powercat-reverse-shell.jpg)
![High-Severity DNS Exfiltration Alert](debrief/06-simulator-dns-exfiltration-alert.jpg)

---

## Indicators of Compromise (IOCs) & Triage Summary

| Alert ID(s) | Severity | Verdict | Escalated | Key Entities & Indicators |
| :--- | :--- | :--- | :--- | :--- |
| **`1000`** | Low | **True Positive** | Yes | `support@tryhatme.com` ↔ `eileen@trendymillineryco[.]me`, `lucie@trendymillineryco[.]me` |
| **`1005`** | Low | **True Positive** | Yes | `michael.ascot@tryhatme.com` (`win-3450`) ← `john@hatmakereurope[.]xyz` (`ImportantInvoice-Febrary.zip`) |
| **`1010–1013`** | Low | **False Positive** | No | `win-3459` / `win-3455` (`services.exe` → `svchost.exe -k wsappx -p` / `WUDFHost.exe`) |
| **`1022, 1024`** | Medium | **True Positive** | Yes | `win-3450` (`powershell.exe` → `net.exe use Z:` / `/delete`) |
| **`1025–1034`** | High | **True Positive** | Yes | `win-3450` (`powercat` → `2[.]tcp[.]ngrok[.]io:18282`; `nslookup.exe` → `*.haz4rdw4re[.]io`) |
| **`1035`** | Low | **False Positive** | No | `contact@tryhatme.com` ← `josephine@gmail.com` (unsolicited promotional spam) |

---

## Remediation & Containment Actions
- Host & Account Containment: Immediately isolate win-3450 from the corporate network, terminate active C2 sessions to 2.tcp.ngrok.io:18282, reset credentials and revoke active tokens for michael.ascot[@]tryhatme.com, and audit support@tryhatme.com for unauthorized forwarding rules.
- Perimeter & DNS Blocking: Block and sinkhole haz4rdw4re[.]io, hatmakereurope[.]xyz, trendymillineryco[.]me, and *.ngrok[.]io across the internal DNS resolver, web proxy, and perimeter firewall.
- Data Loss Assessment & Reimaging: Inspect C:\Users\michael.ascot\downloads\exfiltration\ to determine the exact contents of the exfiltrated ClientPortfolio archive for breach notification compliance, then reimage win-3450 from a verified gold image

---

## Splunk SPL Triage Queries

```spl
# 1. Verify inbound/outbound email interaction with suspicious external domains
index=* "trendymillineryco.me"

# 2. Reconstruct chronological host execution and network timeline on compromised endpoint
index=* host.name="win-3450" | table _time, datasource, event.code, process.parent.name, process.name, process.command_line, DestinationIP, URL | sort _time

# 3. Scope DNS data exfiltration chunks across all endpoints
index=* "haz4rdw4re.io" | table _time, host.name, process.command_line    
