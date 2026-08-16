# Windows Endpoint Investigation & Process Analysis
## Overview
This project documents a Windows endpoint investigation focused on
process analysis, parent-child process relationships, executable
validation, digital signatures, SHA-256 hashes, network connections,
and Windows Security Event Logs.

The investigation aims to determine whether observed endpoint activity
is legitimate or requires further investigation.
## Investigation Objectives
- Identify and analyze running processes on the Windows endpoint.
- Investigate parent-child process relationships and process ancestry.
- Validate executable paths, command lines, digital signatures, and file hashes.
- Correlate network connections with their owning processes.
- Analyze Windows Security Event Logs, with a focus on Event ID 4688.
- Determine whether observed activity is legitimate or requires further investigation.
## Environment
- Operating System: Windows 11
- Version: 25H2
- OS Build: 26200
- Hostname: abdulrahman
- Primary Investigation Tool: PowerShell
- Log Source: Windows Security Event Log
## Investigation Methodology
The investigation followed a structured endpoint analysis workflow:

1. Enumerate running processes and identify relevant Process IDs (PIDs).
2. Analyze parent-child process relationships to establish process ancestry.
3. Identify executable paths and process command lines.
4. Validate executable digital signatures and certificate information.
5. Calculate SHA-256 hashes and perform threat intelligence lookups.
6. Identify active TCP connections and correlate them with owning processes.
7. Analyze Windows Security Event Logs and investigate Process Creation events (Event ID 4688).
8. Correlate process, file, network, and event-log evidence before reaching a conclusion.
## Evidence Collected
### Evidence 01 — Operating System

**Command:**

`winver`

**Result:**

- Operating System: Windows 11
- Version: 25H2
- OS Build: 26200

**Analysis:**

The endpoint was confirmed to be running Windows 11 version 25H2 with OS Build 26200.
### Evidence 02 — Process Enumeration

**Command:**

`Get-Process`

**Purpose:**

Enumerate currently running processes on the Windows endpoint and identify
Process IDs (PIDs) for further investigation.

**Key Observation:**

Multiple processes were identified, including several instances of
`chrome.exe` with different PIDs.

**Analysis:**

The Process ID was used as the primary identifier to distinguish between
different instances of the same process and to correlate process activity
with additional endpoint and network evidence.
### Evidence 03 — Process Identity & Parent Analysis

**Command:**

```powershell
Get-CimInstance -ClassName Win32_Process |
    Where-Object { $_.ProcessId -eq 12100 } |
    Select-Object ProcessId, Name, ParentProcessId, ExecutablePath
    ```

Result:

Process ID: 12100
Process Name: chrome.exe
Parent Process ID: 20328
Executable Path: C:\Program Files\Google\Chrome\Application\chrome.exe

Analysis:

The Process ID (PID) uniquely identifies the investigated process,
which in this case is 12100.

The Parent Process ID (Parent PID) identifies the process that created
the investigated process. In this case, the Parent PID is 20328.

The executable path indicates that the process is located under the
Google Chrome installation directory and is named chrome.exe.

These findings alone are not sufficient to determine that the process
is completely safe. However, at this stage of the investigation, there
are no obvious suspicious indicators associated with the process path
or process identity.

### Evidence 04 — Command Line Analysis

**Command:**

```powershell
Get-CimInstance -ClassName Win32_Process |
    Where-Object { $_.ProcessId -eq 12100 } |
    Select-Object ProcessId, Name, CommandLine
    ```

Result:

Process ID: 12100
Process Name: chrome.exe
Command Line: "C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --no-pre-read-main-dll ...

Analysis:

The command line confirms that the process was launched from the
expected Google Chrome executable path. The --type=renderer argument
indicates that this instance is operating as a Chrome renderer process.

The command line is consistent with normal Chrome multi-process
behavior, and no obvious suspicious argument was identified in the
observed command line. However, command-line analysis alone is not
sufficient to classify the process as completely benign.

### Evidence 05 — Digital Signature Analysis

**Command:**

```powershell
Get-AuthenticodeSignature "C:\Program Files\Google\Chrome\Application\chrome.exe"
```

Result:

Status: Valid
Signer Certificate: Present
Executable: chrome.exe

The signer certificate was further inspected using:

Get-AuthenticodeSignature "C:\Program Files\Google\Chrome\Application\chrome.exe" |
    Select-Object -ExpandProperty SignerCertificate |
    Select-Object Subject

Certificate Subject:

CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US

Analysis:

The executable has a valid digital signature, and the certificate
subject identifies Google LLC as the certificate subject. This provides
additional evidence that the executable is associated with the expected
software publisher.

The valid signature and Google certificate increase confidence in the
legitimacy of the executable. However, digital signature validation alone
is not sufficient to classify the file as completely benign.

**Evidence Screenshot:**

![Chrome Digital Signature](screenshots/chrome-digital-signature.png)


### Evidence 06 — SHA-256 Hash Analysis

**Command:**

```powershell
Get-FileHash "C:\Program Files\Google\Chrome\Application\chrome.exe" -Algorithm SHA256
```

Result:

Algorithm: SHA256
SHA-256: ACEC9403F962F583E9EF47DE6BEB1A86F6676AD26338DDB1A68E2DCE4965999F
File: C:\Program Files\Google\Chrome\Application\chrome.exe

Analysis:

The SHA-256 hash provides a unique cryptographic fingerprint of the
analyzed executable. The hash was collected to identify the exact file
sample and enable comparison with external threat intelligence sources.

The hash was subsequently used to perform a VirusTotal lookup.

**Evidence Screenshot:**

![Chrome SHA-256 Hash](screenshots/chrome-sha256-hash.png)

### Evidence 07 — VirusTotal Threat Intelligence

**Lookup Method:**

The SHA-256 hash of the analyzed executable was searched on VirusTotal.

**File Hash:**

`ACEC9403F962F583E9EF47DE6BEB1A86F6676AD26338DDB1A68E2DCE4965999F`

**Result:**

- Detection Ratio: `0/71`
- File Name: `chrome.exe`
- Malicious Detection: None reported

**Analysis:**

The analyzed SHA-256 hash received a 0/71 detection result at the time
of investigation. No malicious classification was reported for the
identified file sample.

This result provides additional evidence supporting the legitimacy of
the executable. However, a clean VirusTotal result alone does not prove
that a file is completely benign, so it must be correlated with other
evidence such as the executable path, digital signature, process
behavior, and network activity.

**Evidence Screenshot:**

![Chrome VirusTotal 0/71](screenshots/chrome-virustotal-0-71.png)
### Evidence 08 — Network Connection Analysis

**Command:**

```powershell
Get-NetTCPConnection |
    Where-Object { $_.OwningProcess -eq 12100 } |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
```

Result:

No current TCP connection was returned for Process ID 12100 at the time of the investigation.

Analysis:

No active TCP connection associated with the investigated chrome.exe
process (PID 12100) was observed at the time of collection.

This result does not prove that the process never established a network
connection. It only indicates that no matching TCP connection was present
at the time of the query.

Additional network or historical event data would be required to
determine whether the process had previously established network
connections.
### Evidence 09 — Local Network Connection & Process Correlation

**Network Observation:**

- Local Address: `127.0.0.1`
- Local Port: `5432`
- Remote Address: `127.0.0.1`
- Remote Port: `53454`
- Owning Process ID: `18548`

**Process Investigation:**

The owning process was identified using:

```powershell
Get-CimInstance -ClassName Win32_Process |
    Where-Object { $_.ProcessId -eq 18548 } |
    Select-Object ProcessId, Name, CommandLine, ExecutablePath, ParentProcessID
```

Result:

Process ID: 18548
Process Name: postgres.exe
Parent Process ID: 13180

Parent Process Analysis:

postgres.exe (PID 18548)
        ↓
splunk-supervisor.exe (PID 13180)
        ↓
splunkd.exe (PID 6984)
        ↓
services.exe (PID 1704)
        ↓
wininit.exe (PID 1556)

Additional Validation:

The splunkd.exe process was identified at:

C:\Program Files\Splunk\bin\splunkd.exe

Its command line was:

"C:\Program Files\Splunk\bin\splunkd.exe" service

Analysis:

The network connection was associated with postgres.exe through the
Owning Process ID. The connection used the loopback address 127.0.0.1,
indicating local communication within the endpoint rather than a direct
external network connection.

The process ancestry showed a relationship between postgres.exe,
splunk-supervisor.exe, and splunkd.exe. The observed executable path
and command line for splunkd.exe were consistent with the Splunk
installation observed during the investigation.

At this stage, the activity appears consistent with legitimate local
Splunk-related activity, but additional validation was retained before
reaching a final conclusion.
### Evidence 10 — Windows Security Event ID 4688

**Event Source:**

- Log: `Security`
- Event ID: `4688`
- Task: `Process Creation`
- Provider: `Microsoft-Windows-Security-Auditing`
- Level: `Information`
- Keywords: `Audit Success`

**Event Details:**

- Account Name: `Splunkd`
- Account Domain: `NT SERVICE`
- New Process Name: `C:\Program Files\Splunk\bin\splunk-optimize.exe`
- New Process ID: `0x263c` (`9788` decimal)
- Creator Process Name: `C:\Program Files\Splunk\bin\splunkd.exe`
- Creator Process ID: `0x1b48` (`6984` decimal)
- Process Command Line: Not recorded in the event

**Analysis:**

Event ID 4688 confirms that a new process was created. In this event,
`splunkd.exe` was identified as the creator process for
`splunk-optimize.exe`.

The Creator Process ID `0x1b48` corresponds to PID `6984`, matching the
previously identified `splunkd.exe` process. The New Process ID
`0x263c` corresponds to PID `9788`.

The process was created under the `NT SERVICE\Splunkd` service account,
and the executable path is consistent with the Splunk installation
observed during the investigation.

The event confirms process creation and process ancestry, but Event ID
4688 alone does not indicate malicious activity. Additional evidence is
required before assigning a final classification.

**Evidence Screenshot:**

![Event ID 4688 - Splunk Process Creation](screenshots/event-4688-splunk-process-creation.png)

## Findings
### Finding 01 — Chrome Process Legitimacy

**Observed Process:**

- Process: `chrome.exe`
- PID: `12100`
- Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`

**Supporting Evidence:**

- Executable located in the expected Google Chrome installation directory.
- Digital signature status was `Valid`.
- Certificate subject identified `Google LLC`.
- SHA-256 hash was collected for the exact executable.
- VirusTotal reported `0/71` detections for the analyzed hash.
- No active TCP connection associated with PID `12100` was observed at the time of collection.

**Assessment:**

The available evidence is consistent with a legitimate Google Chrome
installation. The process is assessed as **Likely Benign** based on the
evidence collected during this investigation.

This assessment is based on the available evidence and does not imply
that the process can never exhibit malicious behavior.
### Finding 02 — Splunk Process & Local Network Activity

**Observed Activity:**

A local TCP connection was identified between:

- Local Address: `127.0.0.1`
- Local Port: `5432`
- Remote Address: `127.0.0.1`
- Remote Port: `53454`
- Owning Process: `postgres.exe` (PID `18548`)

**Process Correlation:**

The owning process was traced through its parent process chain:

```text
postgres.exe (PID 18548)
        ↓
splunk-supervisor.exe (PID 13180)
        ↓
splunkd.exe (PID 6984)
        ↓
services.exe (PID 1704)
        ↓
wininit.exe (PID 1556)
The splunkd.exe process was identified at:

C:\Program Files\Splunk\bin\splunkd.exe

Its command line was:

"C:\Program Files\Splunk\bin\splunkd.exe" service

Supporting Evidence:

The network connection used the loopback address 127.0.0.1.
The owning process was identified as postgres.exe.
The process ancestry connected the activity to splunkd.exe.
splunkd.exe was located under the expected Splunk installation directory.
Event ID 4688 confirmed that splunkd.exe created splunk-optimize.exe.
The process was running under the NT SERVICE\Splunkd service account.

Assessment:

The observed activity is consistent with legitimate local Splunk-related
activity. No clear malicious indicators were identified from the
evidence collected during this investigation.

The activity is therefore assessed as Likely Benign, while additional
validation could be performed before closing the case.
## Indicators of Compromise (IOCs) & Investigated Artifacts

No confirmed indicators of compromise were identified during the
investigation.

The following artifacts were collected for identification and
correlation purposes:

| Type | Indicator | Assessment |
|---|---|---|
| File | `chrome.exe` | Likely Benign |
| SHA-256 | `ACEC9403F962F583E9EF47DE6BEB1A86F6676AD26338DDB1A68E2DCE4965999F` | No malicious detection observed |
| File | `splunkd.exe` | Likely Benign |
| Network | `127.0.0.1:5432` | Local/Loopback activity |
## Timeline

| Time | Event | Context |
|---|---|---|
| 11:25:22 PM | Process creation events were recorded after Process Creation auditing was enabled. | Lab validation |
| 11:25:24 PM | Additional process creation event was recorded during the test activity. | Lab validation |
| 11:26:05 PM | `splunkd.exe` created `splunk-optimize.exe`. | Windows Security Event ID 4688 |
| Investigation | `chrome.exe` PID `12100` was identified and analyzed. | Process investigation |
| Investigation | SHA-256 hash of `chrome.exe` was calculated and checked against VirusTotal. | Hash / Threat Intelligence |
| Investigation | A local `127.0.0.1:5432` connection was correlated with `postgres.exe` and the Splunk process tree. | Network / Process correlation |
## Conclusion

The investigation did not identify any confirmed indicators of compromise
on the analyzed Windows endpoint.

The investigated `chrome.exe` process was assessed as **Likely Benign**
based on its expected installation path, valid digital signature, Google
LLC certificate, SHA-256 hash, and a `0/71` VirusTotal detection result.
No active TCP connection associated with PID `12100` was observed at the
time of collection.

The observed local network activity on `127.0.0.1:5432` was correlated
with `postgres.exe` and a Splunk-related process hierarchy. The observed
Splunk process path and command line were consistent with the installed
Splunk service.

Windows Security Event ID `4688` provided process-creation evidence and
confirmed that `splunkd.exe` created `splunk-optimize.exe` under the
`NT SERVICE\Splunkd` service account.

Based on the evidence collected during this investigation, no clear
malicious activity was identified. The observed activity is assessed as
**Likely Benign**.

Further validation of the Splunk-related executables could be performed
before formally closing the case.
## Tools Used

- PowerShell
- Windows Security Event Logs
- VirusTotal
- Windows Process and Network Utilities