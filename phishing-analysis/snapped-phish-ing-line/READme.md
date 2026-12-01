# Phishing Campaign & Kit Forensics: Header Spoofing, PDF Redirects & Credential Exfiltration

**Platform:** TryHackMe – *Snapped Phish-ing Line*  
**Tools Used:** Mozilla Thunderbird (Raw `.eml` Inspection), Linux CLI (`strings`, `grep`, `sha256sum`, `unzip`), VirusTotal  
**MITRE ATT&CK Techniques:** T1566.001 (Phishing: Spearphishing Attachment), T1598.003 (Phishing for Information: Spearphishing Link), T1056.003 (Input Capture: Web Portal Capture), T1114.002 (Remote Email Collection / Exfiltration)

---

## 1. Executive Summary
This investigation reconstructs an end-to-end credential-harvesting phishing campaign targeting corporate employees via spoofed accounts-payable invoices. By inspecting raw email headers, extracting embedded URIs from a malicious PDF attachment (`Quote.pdf`), pivoting to an exposed web directory (`/data`), and deconstructing the downloaded phishing kit (`Update365.zip`), the complete attack chain—from initial spoofed mail relay to the adversary's exfiltration drop address (`m3npat@yandex[.]com`)—was uncovered and documented.

---

## 2. Email Header & Sender Spoofing Analysis
Inspecting both the rendered message and raw `.eml` source in Mozilla Thunderbird revealed a spoofed display sender relayed through an external domain that failed domain alignment checks.

* **Visible `From` Address:** `Group Marketing Online Accounts Payable <Accounts.Payable@groupmarketingonline[.]icu>`
* **True `Return-Path` & DKIM Domain:** `goudo-k@po3[.]across[.]or[.]jp` (`d=across.or.jp`), exposing a mismatch between the claimed sender domain (`groupmarketingonline[.]icu`) and the actual sending infrastructure.
* **Lure Mechanism:** Used urgent invoice/quote language (`Subject: Quote for Services Rendered: processed on June 29, 2020, 10:01:32 AM`) with a PDF attachment (`Quote.pdf`, `107 KB`) to bypass basic link-filtering gateways.

![Phishing Email Lure in Thunderbird](screenshots/01-phishing-email-lure.jpg)
![Raw Email Headers and Sender Spoofing](screenshots/02-raw-email-headers.jpg)

---

## 3. Malicious PDF URI Extraction & Archive Hashing (`Quote.pdf` / `Update365.zip`)
Rather than opening the suspicious PDF directly in a document viewer, plain-text string extraction (`strings` + `grep`) was used in the terminal to inspect embedded `/URI` objects safely, followed by cryptographic hashing of the hosted archive.

* **Extracted Redirect URL:** `hxxps://kennaroads[.]buzz/data/Update365/office365`
* **Root Phishing Domain:** `kennaroads[.]buzz` (a compromised WordPress site hosting the hidden phishing kit inside `/data/Update365/`)
* **Impersonated Brand:** **Microsoft** (Office 365 credential-harvesting portal)
* **Archive SHA256 Hash:** `ba3c15267393419eb08c7b2652b8b6b39b406ef300ae8a18fee4d16b19ac9686`

![Terminal PDF URI Extraction and SHA256 Hash](screenshots/03-pdf-url-and-sha256.jpg)

---

## 4. Open Directory & Phishing Kit Reputation (`Update365.zip`)
Traversing up one directory to `hxxp://kennaroads[.]buzz/data/` revealed an unprotected directory listing containing the full zipped phishing kit archive (`Update365.zip`).

* **Archive Filename:** `Update365.zip` (`49` contained files)
* **VirusTotal Reputation:** Flagged malicious by **34/64** security vendors (`trojan.phishmailer/phishingms`), categorized under **`trojan`**, `phishing`, and `hacktool`.

![Exposed /data Directory Listing](screenshots/04-open-directory-data.jpg)
![VirusTotal Phishing Kit Detection](screenshots/05-virustotal-update365.jpg)

---

## 5. Exposed Victim Logs & Source-Code Exfiltration Analysis
Inspecting the live `/data/Update365/` directory and analyzing the extracted PHP source files locally exposed both compromised user records and the adversary's collection email.

* **Compromised Credential Log (`log.txt`):** An exposed plaintext log file inside `/data/Update365/log.txt` recorded harvested corporate credentials, including duplicate submissions from **`michael.ascot@swiftspend[.]finance`** (logged from `158[.]62[.]17[.]197` and `64[.]62[.]197[.]80`).
* **Exfiltration Endpoint (`Validation/submit.php`):** While legacy template scripts (`script.st`, `updat.cmd`) contained leftover placeholder addresses (`jamestanner2299@gmail[.]com`), inspecting line 49 and line 112 of **`Validation/submit.php`** confirmed that active credential submissions were mailed directly to **`m3npat@yandex[.]com`**.

![Exposed Credential Log File](screenshots/06-exposed-credential-log.jpg)
![PHP Source Code Exfiltration Email](screenshots/07-submit-php-exfil.jpg)

---

## 6. Summary of Indicators of Compromise (IoCs)

| Indicator Type | Defanged Value | Context / Role in Attack |
| :--- | :--- | :--- |
| **Sender Email (`From`)** | `Accounts.Payable@groupmarketingonline[.]icu` | Spoofed display sender used in phishing lure |
| **Relay Domain (`Return-Path`)** | `po3[.]across[.]or[.]jp` (`goudo-k@po3[.]across[.]or[.]jp`) | Underlying mail relay domain mismatched with `From` header |
| **Phishing URL & Domain** | `hxxps://kennaroads[.]buzz/data/Update365/office365` | Compromised host serving fake Microsoft 365 login portal |
| **Phishing Kit Hash (SHA256)** | `ba3c15267393419eb08c7b2652b8b6b39b406ef300ae8a18fee4d16b19ac9686` | `Update365.zip` (`49` files, flagged `trojan` on VirusTotal) |
| **Compromised Victim Account** | `michael.ascot@swiftspend[.]finance` | Corporate user recorded multiple times in exposed `log.txt` |
| **Adversary Exfiltration Email** | `m3npat@yandex[.]com` | Hardcoded `$send` recipient in `Validation/submit.php` |

---

## 7. Defensive & Remediation Recommendations
1. **Immediate Account & Credential Containment:** Force an immediate password reset and active session token revocation for `michael.ascot@swiftspend[.]finance` (and all other users listed in `log.txt`), and audit sign-in logs for suspicious logins from `158[.]62[.]17[.]197` and `64[.]62[.]197[.]80`.
2. **Email Gateway & Domain Blocking:** Block inbound mail from `groupmarketingonline[.]icu` and `po3[.]across[.]or[.]jp`, enforce strict DMARC alignment policies (`p=reject`), and block outbound traffic to `kennaroads[.]buzz` at the web proxy/DNS sinkhole.
3. **Abuse Takedown & External Threat Intel:** Submit abuse reports to the hosting provider for `kennaroads[.]buzz` (citing the exposed `/data/Update365/` directory) and to Yandex abuse teams regarding `m3npat@yandex[.]com`.
