# Detection Engineering & Adversary Emulation: Climbing the Pyramid of Pain

**Platform:** TryHackMe — *Summit*

**Focus Areas:** Malware Sandbox Analysis, Pyramid of Pain Progression, Egress Firewall & DNS Sinkholing, Sysmon Log Analysis, Custom Sigma Rule Engineering, MITRE ATT&CK Mapping

**Tools Used:** PicoSecure Malware Sandbox, Firewall & DNS Rule Managers, Sigma Rule Builder, Windows Sysmon Event Logs (`EventID 2`, `EventID 3`, `EventID 4663`)

## Executive Summary

A purple-team detection engineering exercise conducted alongside simulated adversary **Sphinx** (`sphinx@pentesting.thm`) across six iterative malware samples (`sample1.exe` through `sample6.exe`). As static indicators were neutralized, the adversary progressively adapted their tooling and infrastructure—forcing defensive controls up **David Bianco's Pyramid of Pain** from brittle cryptographic hashes and network IOCs to resilient behavioral **Sigma rules** targeting Windows Defender tampering (`TA0005`), periodic C2 beaconing (`TA0011`), and local data staging (`TA0009` / `TA0010`).

## Attack Chain & Detection Engineering

### 1. Hash & IP-Based Containment (`sample1.exe` & `sample2.exe`)

- **Static Hash & Sandbox Analysis:** After blocking the initial hash for `sample1.exe`, the adversary recompiled the binary (`sample2.exe`, `Trojan.Metasploit.A`, SHA256: `d576245e85e6b752b2fdffa43abaab1b2e1383556b0169fd04924d6cebc1cdf9`), invalidating hash-based controls. Dynamic sandbox execution revealed an outbound HTTP `GET` request from PID `1927` to external IP `154.35.10.113:4444` (ASN: *Intrabuzz Hosting Limited*).
  ![Sample 2 Network Activity](debrief/01-sample2-network.jpg)
- **Egress Firewall Containment:** Implemented an egress firewall rule (`Source: Any`, `Destination: 154.35.10.113`, `Action: Deny`) to sever direct C2 socket connections.
  ![Sample 2 Firewall Rule](debrief/02-sample2-firewall-rule.jpg)

### 2. Domain-Level C2 Sinkholing (`sample3.exe`)

- **DNS Resolution & Staged Payload Analysis:** To bypass IP blocks, `sample3.exe` (`Trojan.Metasploit.A`, SHA256: `acb9b1260bcd08a465f9f300ac463b9b1215c097ebe44610359bb80881fe6a05`) queried domain `emudyn.bresonicz.info` (`62.123.140.9`) over ports `1337` and `80` to retrieve a secondary executable (`http://bresonicz.info`).
  ![Sample 3 Network Activity](debrief/03-sample3-network.jpg)
- **DNS Sinkhole Deployment:** Created a malware-category DNS rule denying `emudyn.bresonicz.info` and all associated subdomains, cutting off second-stage payload delivery.
  ![Sample 3 DNS Rule](debrief/04-sample3-dns-rule.jpg)

### 3. Host Artifact Detection: Defender Tampering (`sample4.exe`)

- **Registry Modification Analysis:** With network IOCs blocked, `sample4.exe` (SHA256: `a80cffb40cea83c1a20973a5b803828e67691f71f3c878edb5a139634d7dd422`) attempted defense evasion prior to contacting `cranes0ft.iniware.xyz` (`102.23.20.118`) by writing `1` to `HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring`.
  ![Sample 4 Registry Modification](debrief/05-sample4-registry.jpg)
- **Sigma Rule Engineering (`TA0005`):** Authored and validated a Sysmon registry monitoring Sigma rule (`EventID: 4663`) alerting whenever `DisableRealtimeMonitoring` is set to `1`, mapping the behavior to **Defense Evasion (`TA0005`)**.
  ![Sample 4 Sigma Rule](debrief/06-sample4-sigma-rule.jpg)

### 4. Network Artifact Detection: C2 Beaconing (`sample5.exe`)

- **Traffic Cadence & Packet Size Profiling:** When the adversary migrated to dynamic back-end protocols with rotating infrastructure (`outgoing_connections.log`), auditing 12 hours of outbound traffic from host `10.10.15.12` isolated a recurring heartbeat to `51.102.10.19:443` occurring at exact **30-minute intervals (`1800` seconds)** with a uniform payload size of **`97` bytes** (`THM{c956f455fc076aea829799c0876ee399}`).
  ![Sample 5 Beaconing Log](debrief/07-sample5-beacon-log.jpg)
- **Sigma Rule Engineering (`TA0011`):** Deployed a protocol- and IP-agnostic Sysmon network connection rule (`EventID: 3`) flagging outbound connections matching `Size: 97` bytes and `Frequency: 1800` seconds, mapped to **Command and Control (`TA0011`)**.
  ![Sample 5 Sigma Rule](debrief/08-sample5-sigma-rule.jpg)

### 5. Behavioral TTP Detection: Local Enumeration & Staging (`sample6.exe`)

- **Post-Exploitation Tradecraft Analysis:** For the final iteration (`sample6.exe`, SHA256: `853a41260626117512efaae7553514b5f96c43ca1740e3f9f2e83ab92463d1a`, communicating with `contr0l2hax.info`), command execution logs (`commands.log`) revealed consistent system discovery (`dir`, `net localgroup administrator`, `systeminfo`, `ipconfig /all`, `netstat -ano`) redirected into `%temp%\exfiltr8.log` (`THM{46b21c4410e47dc5729ceadef0fc722e}`).
  ![Sample 6 Command Logs](debrief/09-sample6-commands-log.jpg)
- **Sigma Rule Engineering (`TA0009` / `TA0010`):** Created a Sysmon file creation/modification rule (`EventID: 2`) monitoring `*\AppData\Local\Temp\*` for the creation or modification of `exfiltr8.log`, neutralizing the adversary's core collection and exfiltration workflow regardless of binary or C2 changes.
  ![Sample 6 Sigma Rule](debrief/10-sample6-sigma-rule.jpg)

## Indicators of Compromise (IOCs) & Summary Table

| Indicator Type | Value | Investigation Context |
| :--- | :--- | :--- |
| **Malware Sample (`sample2.exe`)** | `d576245e85e6b752b2fdffa43abaab1b2e1383556b0169fd04924d6cebc1cdf9` | `Trojan.Metasploit.A` binary connecting to hardcoded C2 IP |
| **C2 IP Address (`sample2.exe`)** | `154.35.10.113:4444` | Outbound HTTP `GET` destination (`Intrabuzz Hosting Limited`) |
| **Malware Sample (`sample3.exe`)** | `acb9b1260bcd08a465f9f300ac463b9b1215c097ebe44610359bb80881fe6a05` | `Trojan.Metasploit.A` dropper fetching `backdoor.exe` |
| **C2 Domain (`sample3.exe`)** | `emudyn[.]bresonicz[.]info` (`62.123.140.9`) | External C2 domain hosting second-stage executable on port `80`/`1337` |
| **Registry Artifact (`sample4.exe`)** | `HKLM\...\Real-Time Protection\DisableRealtimeMonitoring = 1` | Host tampering attempt to disable Windows Defender prior to C2 check-in |
| **C2 Domain (`sample4.exe`)** | `cranes0ft[.]iniware[.]xyz` (`102.23.20.118`) | Secondary C2 server queried after Defender modification |
| **Beacon Pattern (`sample5.exe`)** | `51.102.10.19:443` (`97` bytes / `1800` sec) | Periodic C2 heartbeat from internal host `10.10.15.12` |
| **Staging Artifact (`sample6.exe`)** | `%temp%\exfiltr8.log` | Local staging file collecting host, user, and network enumeration output |
| **C2 Domain (`sample6.exe`)** | `contr0l2hax[.]info` (`182.44.41.12`) | Final custom-tooling C2 endpoint (`sample6.exe`) |

---
## Remediation & Defensive Recommendations

- Prioritize Behavioral Detections Over Static IOCs: Maintain automated Sigma/SIEM rules for registry tampering, periodic beaconing anomalies, and suspicious staging in user-writable directories (`%TEMP%, %APPDATA%`) rather than relying solely on hash or IP blocklists.
- Harden Endpoint Tamper Protection: Enforce Windows Defender Tamper Protection via Group Policy or Intune so user-mode or local administrative processes cannot modify `DisableRealtimeMonitoring`.
- Restrict Native Discovery & Staging Utilities: Audit and alert on rapid execution chains of native enumeration commands (`systeminfo, net localgroup, netstat, ipconfig`) writing output to `.log` or .`txt files` in temporary directories.

## Sigma Rules Deployed

```yaml
# 1. Host Artifact: Windows Defender Real-Time Protection Tampering (TA0005)
title: Modification of Windows Defender Real-Time Protection
id: windows_registry_defender_disable_realtime
detection:
  selection:
    EventID: 4663
    ObjectType: Key
    ObjectName: 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection'
    NewValue: 'DisableRealtimeMonitoring=1'
  condition: selection
level: high

# 2. Network Artifact: Periodic C2 Beacon Detection (TA0011)
title: Alert on Suspicious Beacon Network Connections
id: network_connections_criteria_sysmon
detection:
  selection:
    EventID: 3
    RemoteIP: '*'
    RemotePort: '*'
    Size: 97
    Frequency: 1800 seconds
  condition: selection
level: high

# 3. Behavioral TTP: Temp Directory Data Staging & Exfiltration (TA0009 / TA0010)
title: Alert on Potential Exfiltration through File Creation or Modification
id: sysmon_file_creation_modification_temp
detection:
  selection:
    EventID: 2
    TargetFilename: '*\exfiltr8.log'
    TargetPath: '*\\AppData\\Local\\Temp\\*'
  condition: selection
level: high
