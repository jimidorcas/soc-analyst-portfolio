# Phishing Triage & Malware Sandboxing: Email Header, URL, and Attachment Analysis

**Tools Used:** Mozilla Thunderbird (Raw `.eml` Source Inspection), Message Header Analyzer (MHA), ANY.RUN Interactive Malware Sandbox  
**MITRE ATT&CK Techniques:** T1566.001 (Phishing: Spearphishing Attachment), T1566.002 (Phishing: Spearphishing Link), T1203 (Exploitation for Client Execution – CVE-2017-11882), T1071.001 (Application Layer Protocol: Web Protocols)

---

## 1. Executive Summary
This investigation demonstrates an end-to-end Tier 1/Tier 2 SOC phishing triage workflow across three distinct phishing lures: a brand-impersonation credential-harvesting email, a malicious PDF lure (`Payment-updateid.pdf`), and a weaponized Excel spreadsheet (`CBJ200620039539.xlsx`). Using raw `.eml` source inspection, automated header timeline reconstruction, and dynamic sandbox detonation in **ANY.RUN**, spoofing indicators, shortened redirect chains, and Equation Editor exploitation (`CVE-2017-11882`) were identified and defanged for defensive blocking.

---

## 2. Case 1: Brand Impersonation & Header Analysis (`Phish3Case1.eml`)
Inspecting the raw email source (`View -> Message Source`) in Mozilla Thunderbird and reconstructing the relay timeline via **Message Header Analyzer** exposed clear sender spoofing and authentication failures behind a fake Netflix account-hold lure (`Subject: YourNetflixAccountisonHold`).

* **Impersonated Brand & Recipient:** `Netflix` targeting `redacted@yahoo[.]com`
* **Display Name vs. Return-Path Spoofing:**
  * `From`: `Netflix <JGQ47waZe1xYVBrkeDg-J0g7ODDQwWdR@J0g7ODDQwWdR-yVkCaBkTNp.gogolecloud[.]com>` (typosquatted domain)
  * `Return-Path`: `postmaster@etekno[.]xyz`
* **Email Authentication Failures (`Authentication-Results`):** `spf=none` (`smtp.mailfrom=etekno[.]xyz`), `dkim=unknown`, `dmarc=unknown`
* **Originating & Relay IPs:** Relayed through `180[.]242[.]199[.]101` (`://google.com`) and `209[.]85[.]167[.]226` to receiving server `10[.]197[.]37[.]234`
* **Safe URL Extraction:** Rather than interacting with the rendered HTML button, inspecting the raw `<a href=...>` anchor tag in the message source extracted the shortened redirect URL (`hxxps://t[.]co/yuxfZm8KPg?amp=1`) without triggering external tracking pixels.

![Message Header Analyzer Relay Timeline](screenshots/01-header-timeline.jpg)
![SPF DKIM DMARC Authentication Failures](screenshots/02-spf-dkim-dmarc-headers.jpg)

---

## 3. Case 2: Malicious PDF Lure Detonation (`Payment-updateid.pdf`)
Analyzing a suspected Netflix billing PDF attachment inside **ANY.RUN** revealed embedded script/browser execution redirecting the victim to an external credential-harvesting page.

* **ANY.RUN Classification Verdict:** `Suspicious activity`
* **Attachment File Details:**
  * **Filename:** `Payment-updateid.pdf` (`193.20 KB`, created with Microsoft Word 2016)
  * **MD5:** `4A2775EAE2EBEF41901A3F08038857C8`
  * **SHA256:** `CC6F1A04810BC8168AEEC8D897DB07C2C0FC161E8310B5BCE1AFBED420E2C24`
* **Process Execution Lineage:** `AcroRd32.exe` (PID 2088) spawned Internet Explorer (`iexplore.exe`, PID 1840) with command-line argument `hxxps://lihi1[.]com/JqdmJ`.
* **DNS Resolution:** The domain `lihi1[.]com` resolved to `35[.]244[.]149[.]249` (TCP port `443`).

![ANY.RUN PDF Sandbox Execution and DNS Resolution](screenshots/03-anyrun-pdf-dns.jpg)

---

## 4. Case 3: Weaponized Excel Attachment (`CBJ200620039539.xlsx`)
Detonating a supplier-themed Excel lure (`CBJ200620039539.xlsx`) in **ANY.RUN** confirmed active exploitation of Microsoft Equation Editor to download a secondary Windows executable (`COVID19.exe`).

* **ANY.RUN Classification Verdict:** `Malicious activity` (`100/100` threat score)
* **Attachment File Details:**
  * **Filename:** `CBJ200620039539.xlsx`
  * **MD5:** `F7F4EC2A0ADC9CC33CDBC7D548A6BEF9`
* **Exploitation & Process Lineage (`CVE-2017-11882`):**
  * `EXCEL.EXE /dde` (PID 1016) spawned `EQNEDT32.EXE -Embedding` (PID 1068) via COM (`C:\Program Files\Common Files\Microsoft Shared\EQUATION\EQNEDT32.EXE`), exploiting the `CVE-2017-11882` memory corruption vulnerability.
* **Malware Payload Delivery & Network Threats:**
  * `EQNEDT32.EXE` issued an HTTP `GET` request to `hxxp://biz9holdings[.]com/INVOICE/COVID19.exe` (resolving to `204[.]11[.]56[.]48:80`), followed by a `302` redirect to `findresults[.]site`.
  * **IDS Alerts Triggered:** `ET TROJAN Possible Malicious Macro DL EXE Feb 2016` (SID `2022550`) and `ET INFO Suspicious GET Request with Possible COVID-19 URI M1` (SID `2029753`).

![ANY.RUN Excel Equation Editor Exploitation](screenshots/04-anyrun-excel-eqnedt32jpg.jpg)
![ANY.RUN Network Threats and Payload Download](screenshots/05-anyrun-excel-network-threats.jpg)

---

## 5. Summary of Indicators of Compromise (IoCs)

| Case | Indicator Type | Defanged Value | Context / Verdict |
| :--- | :--- | :--- | :--- |
| **Case 1 (`.eml`)** | Spoofed Domain | `gogolecloud[.]com` / `etekno[.]xyz` | Typosquatted `From` domain & `Return-Path` (`spf=none`) |
| **Case 1 (`.eml`)** | Phishing Link | `hxxps://t[.]co/yuxfZm8KPg?amp=1` | Shortened redirect embedded in HTML button |
| **Case 2 (`.pdf`)** | File Hash (MD5) | `4A2775EAE2EBEF41901A3F08038857C8` | `Payment-updateid.pdf` (`Suspicious activity`) |
| **Case 2 (`.pdf`)** | Phishing URL & IP | `hxxps://lihi1[.]com/JqdmJ` (`35[.]244[.]149[.]249`) | Launched via `iexplore.exe` from Adobe Reader |
| **Case 3 (`.xlsx`)** | File Hash (MD5) | `F7F4EC2A0ADC9CC33CDBC7D548A6BEF9` | `CBJ200620039539.xlsx` (`CVE-2017-11882` exploit) |
| **Case 3 (`.xlsx`)** | Payload URL & IP | `hxxp://biz9holdings[.]com/INVOICE/COVID19.exe` (`204[.]11[.]56[.]48`) | Secondary Trojan executable downloaded by `EQNEDT32.EXE` |

---

## 6. Defensive & Email Security Recommendations
1. **Enforce Strict DMARC, SPF & DKIM Policies:** Configure email gateways to quarantine or reject unauthenticated external mail failing SPF/DKIM alignment (`p=reject`) and flag lookalike display names or typosquatted domains (`gogolecloud[.]com`).
2. **Patch & Disable Legacy Equation Editor:** Ensure Microsoft Office security updates addressing `CVE-2017-11882` are applied across all endpoints and disable `EQNEDT32.EXE` via registry kill-bits where legacy equation editing is unnecessary.
3. **Block High-Risk Attachment & Redirect Behaviors:** Strip or sandbox macro-enabled/DDE Office documents and PDFs containing external URI actions at the Secure Email Gateway (SEG), and block the extracted IoC domains, URLs, and IPs at the proxy/firewall.
