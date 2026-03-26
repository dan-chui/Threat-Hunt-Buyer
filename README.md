# Threat Hunt Report: Ransomware Intrusion Investigation

## Overview

This threat hunt investigated suspicious activity across multiple hosts using Microsoft Defender for Endpoint telemetry. The goal was to reconstruct the attack lifecycle, identify attacker techniques, and determine the scope of compromise.

The investigation revealed a multi-stage attack involving reconnaissance, credential discovery, command-and-control activity, data staging, and ransomware deployment.

---

⚠️ Educational / Defensive Security Disclaimer

This repository contains cybersecurity learning exercises and defensive
security analysis. The materials document investigations, threat hunting,
or incident response scenarios for educational and portfolio purposes.

No malware, exploits, or offensive tooling are distributed in this repository.
Any IP addresses, indicators, or artifacts are included strictly for analysis
and educational demonstration.

---

## Environment

### Telemetry Source

Microsoft Defender for Endpoint
Advanced Hunting (KQL)

### Tables Used

- DeviceProcessEvents
- DeviceFileEvents
- DeviceNetworkEvents
- DeviceEvents

### Systems Investigated

AS-PC2, AS-SRV

---

## MITRE ATT&CK Mapping

| Attack Phase      | Technique                          |
| ----------------- | ---------------------------------- |
| Initial Access    | T1105 – Ingress Tool Transfer      |
| Execution         | T1059 – Command Execution          |
| Discovery         | T1046 – Network Service Discovery  |
| Credential Access | T1003 – OS Credential Dumping      |
| Command & Control | T1071 – Application Layer Protocol |
| Exfiltration Prep | T1560 – Archive Collected Data     |
| Defense Evasion   | T1562 – Disable Security Tools     |
| Impact            | T1486 – Data Encrypted for Impact  |

---

## Attack Timeline

A [22:10 Reconnaissance Begins | Network scanning activity observed]

B [22:12 Tools Downloaded | LOLBins used to download tools]

C [22:14 Security Controls Disabled]

D [22:15 Credential Discovery | tasklist | findstr lsass]

E [22:16 Data Staging Activity]

F [22:18:33 Ransom Note Dropped | Encryption Begins]

G [22:19 Backup Destruction | vssadmin delete shadows /all /quiet]

H [22:20 Ransomware Binary Deleted]

A --> B --> C --> D --> E --> F --> G --> H

---

## Attack Flow (MITRE ATT&CK)

![Attack Flow (MITRE ATT&CK)](images/Attack_Flow_MITRE_ATT&CK.png)

---

## Phase 1 - Reconnaissance

The attacker conducted network reconnaissance to identify accessible systems.

### Tool observed

advanced_ip_scanner.exe

### Detection Query

```kql
DeviceProcessEvents
| where ProcessCommandLine has "scanner"
| project Timestamp, DeviceName, FileName, ProcessCommandLine
```

---

## Phase 2 - Credential Discovery

The attacker searched for the LSASS process to prepare for credential theft.

### Command Used

tasklist | findstr lsass

### Detection Query

```kql
DeviceProcessEvents
| where ProcessCommandLine has "tasklist"
| project Timestamp, DeviceName, ProcessCommandLine
```

---

## Phase 3 - Command and Control

A remote access tool was deployed to maintain persistence.

### Tool Observed

AnyDesk.exe

### Detection Query

```kql
DeviceProcessEvents
| where FileName =~ "AnyDesk.exe"
| project Timestamp, DeviceName, ProcessCommandLine
```

---

## Phase 4 - Data Staging

Files were compressed prior to potential data exfiltration.

### Detection Query

```kql
DeviceFileEvents
| where FileName matches regex @".\*\.(zip|7z|rar)$"
| project Timestamp, FileName, FolderPath, InitiatingProcessFileName
```

---

## Phase 5 - Ransomware Deployment

The ransomware binary identified during the investigation was:
updater.exe

SHA256:
e609d070ee9f76934d73353be4ef7ff34b3ecc3a2d1e5d052140ed4cb9e4752b

### Detection Query

```kql
DeviceProcessEvents
| where SHA256 == "e609d070ee9f76934d73353be4ef7ff34b3ecc3a2d1e5d052140ed4cb9e4752b"
| project Timestamp, DeviceName, FileName, ProcessCommandLine
```

---

## Phase 6 - Backup Destruction

The attacker deleted backup copies to prevent recovery.

### Command used

vssadmin delete shadows /all /quiet

### Detection Query

```kql
DeviceProcessEvents
| where ProcessCommandLine has "vssadmin delete shadows"
| project Timestamp, DeviceName, ProcessCommandLine
```

---

## Phase 7 - Encryption

Encryption began when the ransom note was created.

### Ransom note time

22:18:33 UTC

### Detection Query

```kql
DeviceFileEvents
| where FileName has_any ("readme","decrypt","recover","ransom")
| project Timestamp, DeviceName, FileName, FolderPath
```

---

## Phase 8 - Evidence Cleanup

After execution, the attacker removed the ransomware binary.

### Detection Query

```kql
DeviceProcessEvents
| where ProcessCommandLine has "updater.exe"
| where ProcessCommandLine has_any ("del","Remove-Item")
| project Timestamp, DeviceName, ProcessCommandLine
```

---

## Scope of Compromise

Ransomware activity was observed on the following hosts:
AS-PC2, AS-SRV

---

## Indicators of Compromise

**Malware File:**
updater.exe

**SHA256:**
e609d070ee9f76934d73353be4ef7ff34b3ecc3a2d1e5d052140ed4cb9e4752b

**Shadow Copy Deletion Command:**
vssadmin delete shadows /all /quiet

**Credential Discovery Command:**
tasklist | findstr lsass

---

## Screenshots of Key Queries and Results

To support the investigation, screenshots of key Defender Advanced Hunting queries and results are included in this repository. These screenshots provide visual confirmation of the telemetry used to reconstruct the attack timeline.

![Reconnaissance query](images/1_reconnaissance_query.png)

---

![Credential discovery query](images/2_credential_discovery_query.png)

---

![Ransomware execution query](images/3_ransomware_execution_query.png)

---

![Shadow copy deletion query](images/4_shadow_copy_deletion.png)

---

![Ransom note creation query](images/5_ransom_note_creation.png)

---

## Detection Opportunities

Organizations can detect similar attacks by monitoring for:

### Suspicious LOLBin Downloads

certutil | powershell Invoke-WebRequest | bitsadmin

### Credential Discovery Commands

tasklist | findstr lsass

### Shadow Copy Deletion

vssadmin delete shadows | wmic shadowcopy delete

### Suspicious Archive Creation

Files created in:
C:\ProgramData |
C:\Users\Public |
C:\Windows\Temp

---

## Conclusion

This threat hunt reconstructed a ransomware intrusion using Microsoft Defender telemetry. The attacker conducted reconnaissance, credential discovery, persistence establishment, and data staging before deploying ransomware.

Monitoring LOLBin downloads, credential discovery commands, shadow copy deletion, and archive creation can significantly improve ransomware detection and response times.
