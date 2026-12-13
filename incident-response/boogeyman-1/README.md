# End-to-End DFIR Investigation: Phishing Lure to DNS Exfiltration (Boogeyman 1)

**Platform:** TryHackMe — *Boogeyman 1*  
**Focus Areas:** Phishing Email Triage (`.eml`), Windows Shortcut Forensics (`LNKParse`), Endpoint Script Block Analysis (`PowerShell EVTX/JSON`), Network C2 & DNS Exfiltration Reconstruction (`tshark`), and Credential Store Recovery (`KeePass`)  
**Tools Used:** `grep`, `7z`, `lnkparse`, `jq`, `tshark`, `xxd`, `KeePass2`

---

## Executive Summary

A multi-artifact Digital Forensics and Incident Response (DFIR) investigation into the compromise of **Julianne Westcott**, a Finance employee at **Quick Logistics LLC** (`QL-WKSTN-5693`). Attributed to the **Boogeyman** threat group targeting the logistics sector, the intrusion began with a spoofed invoice spear-phishing email impersonating partner **B Packaging Inc.** (`agriffin@bpakcaging.xyz`). By correlating email headers, malicious `.lnk` shortcut metadata, PowerShell Operational logs (`EventID 4104`), and full packet captures (`capture.pcapng`), the investigation reconstructed the entire attack chain—culminating in the DNS exfiltration and decryption of a company KeePass database (`protected_data.kdbx`).

---

## Attack Chain & Investigation Findings

### 1. Phishing Triage & Encrypted Archive Inspection (`dump.eml`)
* **Spoofed Partner Lure:** Parsed raw headers in `dump.eml` to confirm the sender impersonated Arthur Griffin (`agriffin@bpakcaging.xyz`) targeting victim `julianne.westcott@hotmail.com` via third-party mail relay **`elasticemail.com`**.
* **Password-Protected Attachment:** Decoded the email body to extract archive password **`Invoice2023!`** and inspected `Invoice.zip` via `7z l`, revealing a masqueraded Windows shortcut (`Invoice_20230103.lnk`).

![EML Header and Encrypted Archive Triage](debrief/01-eml-header-and-archive-triage.jpg)

---

### 2. Static `.lnk` Shortcut Forensics (`LNKParse`)
* **Hidden PowerShell Execution:** Parsed `Invoice_20230103.lnk` with `lnkparse`, exposing a target path pointing to `powershell.exe` with arguments `-nop -windowstyle hidden -enc ...`.
* **First-Stage Downloader:** Decoding the UTF-16LE Base64 payload revealed an initial download cradle fetching stage-two tooling from `http://bpakcaging.xyz`.

![LNKParse Encoded PowerShell Payload](debrief/02-lnkparse-encoded-payload.jpg)

---

### 3. Endpoint Post-Exploitation Analysis (`powershell.json`)
* **Reconnaissance & Database Harvesting:** Extracting `ScriptBlockText` (`EventID 4104`) from `powershell.json` using `jq` confirmed the attacker downloaded **`Seatbelt.exe`** (`sb.exe`) for host enumeration and deployed `sq3.exe` to query the victim's Windows **Sticky Notes** SQLite database (`C:\Users\j.westcott\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`).
* **Hex-Encoded DNS Exfiltration:** Identified a PowerShell exfiltration loop reading `C:\Users\j.westcott\Documents\protected_data.kdbx` (`KeePass` database), converting the raw bytes to **`hex`**, and transmitting 50-character chunks via **`nslookup`** A-record queries to `bpakcaging.xyz`.

![PowerShell ScriptBlockText Forensic Timeline](debrief/03-jq-powershell-log-analysis.jpg)

---

### 4. Network C2 & DNS Exfiltration Reassembly (`capture.pcapng`)
* **Staging Server & HTTP C2 Channel:** Inspecting `capture.pcapng` with `tshark` identified **`Python`** (`SimpleHTTP/0.6 Python/3.10.7`) hosting the payload server and an HTTP **`POST`** C2 channel (`/27fe2489`) over port `8080`.
* **Master Password Recovery:** Decoding the C2 `POST` stream exposed the `sq3.exe` query output from Sticky Notes, revealing the victim's KeePass master password: **`%p9^3!lL^Mz47E2GaT^y`**.
* **Database Reconstruction & Impact Assessment:** Extracted all hex-encoded DNS queries targeting `bpakcaging.xyz`, converted the stream back to binary via `xxd -r -p` (`recovered.kdbx`), and unlocked the database in `KeePass2`—confirming compromise of Quick Logistics LLC's corporate card (**`4024007128269551`**, CVV `970`, Exp `3/2028`).

![Tshark Python Server and C2 Traffic](debrief/04-tshark-c2-http-traffic.jpg)
![Decoded Sticky Notes Master Password](debrief/05-c2-stickynotes-password-recovery.jpg)
![Reconstructed KeePass Database Unlocked](debrief/06-dns-exfil-keepass-unlocked.jpg)

---

## Indicators of Compromise (IOCs) & Summary Table

| Kill Chain Stage | Indicator / Artifact | Value |
| :--- | :--- | :--- |
| **Delivery** | Spoofed Sender / Relay | `agriffin@bpakcaging[.]xyz` via `elasticemail[.]com` |
| **Delivery** | Target Victim / Host | `julianne.westcott@hotmail.com` (`QL-WKSTN-5693`) |
| **Delivery** | Archive / Password / LNK | `Invoice.zip` (`Invoice2023!`) → `Invoice_20230103.lnk` |
| **Execution** | Staging & C2 Domains | `files[.]bpakcaging[.]xyz`, `cdn[.]bpakcaging[.]xyz` (`Python` HTTP / port `8080` `POST`) |
| **Discovery** | Enumeration & DB Tools | `Seatbelt.exe` (`sb.exe`), `sq3.exe` |
| **Collection** | Harvested Local Databases | `plum.sqlite` (Sticky Notes), `protected_data.kdbx` (KeePass) |
| **Exfiltration** | DNS Exfil Method & Target | Hex-encoded `nslookup` A-queries to `*.bpakcaging[.]xyz` (`167[.]71[.]211[.]113`) |
| **Impact** | Compromised Master Password & Card | `%p9^3!lL^Mz47E2GaT^y` / Card `4024007128269551` (`3/2028`, CVV `970`) |

---

## CLI Investigation Reference Commands

```bash
# 1. Extract headers, decode body, and inspect encrypted attachment safely
grep -iE "^(From|To|Return-Path|DKIM-Signature|List-Unsubscribe):" dump.eml
python3 -c 'import email; msg=email.message_from_file(open("dump.eml")); print("\n".join(p.get_payload(decode=True).decode(errors="ignore") for p in msg.walk() if p.get_content_maintype()=="text"))'
unzip -P "Invoice2023!" Invoice.zip && lnkparse Invoice_20230103.lnk

# 2. Extract unique PowerShell ScriptBlockText commands from EVTX JSON
jq -r '.ScriptBlockText // empty' powershell.json | grep -v "^Set-StrictMode" | sort -u

# 3. Reconstruct binary KeePass database from hex-encoded DNS exfiltration queries
tshark -r capture.pcapng -Y 'dns.flags.response == 0 && dns.qry.name contains "bpakcaging.xyz"' -T fields -e dns.qry.name | grep -E "^[0-9a-fA-F]+\.bpakcaging\.xyz\$" | sed 's/\.bpakcaging\.xyz//g' | uniq | tr -d '\n' | xxd -r -p > recovered.kdbx
```

---

## Remediation & Defensive Recommendations
* **Immediate Containment & Credential Rotation:** Isolate `QL-WKSTN-5693`, block `bpakcaging[.]xyz` and `167[.]71[.]211[.]113` at the perimeter firewall and DNS resolver, immediately cancel corporate card `4024007128269551`, and rotate all credentials stored inside `protected_data.kdbx`.
* **Eliminate Insecure Password Storage:** Enforce enterprise password manager policies prohibiting the storage of master passwords inside plaintext utilities like Windows Sticky Notes (`plum.sqlite`).
* **Endpoint & DNS Hardening:** Block execution of `.lnk` files extracted from external archives via Attack Surface Reduction (ASR) rules, enable PowerShell Constrained Language Mode, and deploy DNS anomaly detection alerting on high-entropy subdomain lengths and `nslookup` query bursts.
