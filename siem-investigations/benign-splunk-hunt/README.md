# SIEM Threat Hunting: Detecting Imposter Accounts & LOLBIN C2 Staging in Splunk

**Platform:** TryHackMe — *Benign*  
**Focus Areas:** Frequency Analysis, Imposter Account Detection, Unauthorized Scheduled Tasks, Living-off-the-Land Binaries (LOLBINs), and External C2 Payload Retrieval  
**Tools Used:** Splunk Enterprise (SPL), Windows Security Event Logs (`EventID 4688`)

---

## Executive Summary

An unguided threat-hunting investigation across **13,959** Windows Security event logs (`March 2022`) to identify anomalous user behavior within a corporate environment (`cybertees.local`). By combining frequency aggregation (`stats count`), rare-value outlier detection, and process command-line auditing, the investigation uncovered a typosquatted imposter account, unauthorized scheduled task execution by HR personnel, and a Living-off-the-Land Binary (`certutil.exe`) payload download from an external paste service.

---

## Attack Chain & Investigation Findings

### 1. Baseline Scope & Imposter Account Detection
* **Log Volume Scoping:** Queried all March 2022 events (`index=* date_month=march date_year=2022`), establishing a baseline of **13,959** Windows Security logs.
* **Rare-Value Outlier Analysis:** Aggregating activity by `UserName` (`index=* | stats count by UserName`) revealed 10 active accounts averaging ~1,000+ events each alongside a single anomalous outlier: **`Amel1a`** (`1` event), a typosquatted imposter mimicking legitimate user `Amelia` (`1,071` events).

![Splunk Imposter Account Frequency Analysis](screenshots/01-splunk-imposter-account-stats.jpg)

---

### 2. Unauthorized Scheduled Task Execution (`schtasks.exe`)
* **Behavioral Baseline Comparison:** Filtering process creation logs (`EventID 4688`) for `schtasks.exe` showed expected administrative usage by IT staff (`James`: 32, `Moin`: 28, `Katrina`: 26).
* **HR Department Anomaly:** Isolated a single unauthorized execution by HR employee **`Chris.fort`**, flagging anomalous persistence/scheduling activity outside IT administrative workflows.

![Splunk Scheduled Task Outlier](screenshots/02-splunk-schtasks-anomaly.heic)

---

### 3. LOLBIN Ingress Tool Transfer & External C2 Staging
* **Command-Line Auditing:** Hunting for HTTP/download keywords across process command lines (`CommandLine="*http*" OR CommandLine="*urlcache*" OR CommandLine="*download*"`) isolated a malicious execution on workstation **`HR_01`** under HR user **`haroon`** on **`2022-03-04`**.
* **Payload Delivery Mechanism:** The adversary abused Windows `certutil.exe` (`-urlcache -f`) to download a second-stage file (`benign.exe`) from third-party paste host `controlc.com` (`https://controlc.com`), containing the malicious flag marker `THM{KJ&*H^B0}`.

![Splunk Certutil LOLBIN C2 Execution](screenshots/03-splunk-certutil-c2-download.jpg)

---

## Indicators of Compromise (IOCs) & Summary Table

| Indicator Type | Value | Investigation Context |
| :--- | :--- | :--- |
| **Imposter Account** | `Amel1a` | Typosquatted user account (`1` event vs. `Amelia`'s `1,071`) |
| **Anomalous Scheduled Task User** | `Chris.fort` | HR user executing `schtasks.exe` (`1` event) |
| **Compromised Host / User** | `HR_01` / `haroon` | Endpoint where `certutil.exe` ingress transfer occurred (`2022-03-04`) |
| **Abused LOLBIN** | `certutil.exe` | Executed with `-urlcache -f` to bypass standard browser downloads |
| **External C2 Domain / URL** | `controlc[.]com` (`hxxps://controlc[.]com/e4d11035`) | Third-party hosting service delivering staged payload |
| **Dropped Payload / Marker** | `benign.exe` / `THM{KJ&*H^B0}` | File written to disk and embedded indicator string |

---

## Splunk SPL Queries Used

```spl
# 1. Scope total March 2022 event volume
index=* date_month=march date_year=2022

# 2. Identify low-frequency imposter accounts via rare-value aggregation
index=* | stats count by UserName

# 3. Audit scheduled task executions across departments
index=* schtasks.exe | table _time, UserName, Image, CommandLine

# 4. Hunt LOLBIN ingress tool transfers via process command lines
index=* (CommandLine="*http*" OR CommandLine="*urlcache*" OR CommandLine="*download*") | table _time, UserName, HostName, CommandLine
```

---

## Remediation & Defensive Recommendations
* **Disable & Audit Imposter Accounts:** Immediately disable `Amel1a` in Active Directory and review authentication logs for any lateral movement or privilege changes.
* **Restrict LOLBIN Execution:** Implement AppLocker or Windows Defender Application Control (WDAC) policies to block unauthorized execution of `certutil.exe` with `-urlcache` flags by non-administrative users.
* **SIEM Detection Rules:** Create scheduled Splunk alerts for `schtasks.exe` execution outside IT admin groups and outbound HTTP requests initiated by native Windows binaries (`certutil.exe`, `bitsadmin.exe`, `mshta.exe`).
