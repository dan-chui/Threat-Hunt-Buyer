# Threat Hunting Queries

This document contains the Microsoft Defender Advanced Hunting (KQL) queries used during the ransomware investigation.

These queries were used to identify reconnaissance activity, credential discovery, ransomware deployment, and evidence cleanup.

---

# Reconnaissance Detection

## Network Scanner Detection

```kql
DeviceProcessEvents
| where ProcessCommandLine has "scanner"
| project Timestamp, DeviceName, FileName, ProcessCommandLine
| order by Timestamp desc
```

---

## Credential Discovery

### LSASS Enumeration

```kql
DeviceProcessEvents
| where ProcessCommandLine has "tasklist"
| where ProcessCommandLine has "lsass"
| project Timestamp, DeviceName, ProcessCommandLine
```

---

## Remote Access Tool Detection

### AnyDesk Execution

```kql
DeviceProcessEvents
| where FileName =~ "AnyDesk.exe"
| project Timestamp, DeviceName, ProcessCommandLine
```

---

## Archive Creation (Data Staging)

```kql
DeviceFileEvents
| where FileName matches regex @".*\.(zip|7z|rar)$"
| project Timestamp, FileName, FolderPath, InitiatingProcessFileName
```

---

## Ransomware Execution

```kql
DeviceProcessEvents
| where SHA256 == "e609d070ee9f76934d73353be4ef7ff34b3ecc3a2d1e5d052140ed4cb9e4752b"
| project Timestamp, DeviceName, FileName, ProcessCommandLine
```

---

## Shadow Copy Deletion

```kql
DeviceProcessEvents
| where ProcessCommandLine has "vssadmin delete shadows"
| project Timestamp, DeviceName, ProcessCommandLine
```

---

## Ransom Note Creation

```kql
DeviceFileEvents
| where FileName has_any ("readme","decrypt","recover","ransom")
| project Timestamp, DeviceName, FileName, FolderPath
```

---

## Cleanup Activity

### Detect ransomware deletion

```kql
DeviceProcessEvents
| where ProcessCommandLine has "updater.exe"
| where ProcessCommandLine has_any ("del","Remove-Item")
| project Timestamp, DeviceName, ProcessCommandLine
```

---

## Determine Scope of Compromise

```kql
DeviceProcessEvents
| where SHA256 == "e609d070ee9f76934d73353be4ef7ff34b3ecc3a2d1e5d052140ed4cb9e4752b"
| summarize by DeviceName
```

---

## Notes

These queries were used iteratively during the investigation to reconstruct attacker behavior and identify compromised hosts.
