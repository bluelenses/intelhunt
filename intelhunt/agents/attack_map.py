"""Starter MITRE ATT&CK keyword map.

A small, hand-curated subset of Enterprise ATT&CK techniques with keywords that
commonly appear in advisories, the log sources that would show the behaviour,
and command-line hints for draft Sigma rules.

Roadmap: replace with the full ATT&CK STIX dataset
(https://github.com/mitre-attack/attack-stix-data) plus model-assisted mapping.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    tactic: str
    keywords: tuple[str, ...]
    log_sources: tuple[str, ...]
    sigma_hints: tuple[str, ...] = ()


TECHNIQUES: tuple[Technique, ...] = (
    Technique("T1566", "Phishing", "initial-access",
              ("phishing", "spearphishing", "malicious attachment", "malicious email"),
              ("Email gateway logs", "Microsoft 365 / mail audit logs")),
    Technique("T1190", "Exploit Public-Facing Application", "initial-access",
              ("exploit public-facing", "exploited a vulnerability", "exploiting a vulnerability",
               "remote code execution", "unpatched"),
              ("Web server logs", "WAF logs", "Vulnerability scan results")),
    Technique("T1133", "External Remote Services", "initial-access",
              ("vpn", "external remote services", "citrix", "remote access gateway"),
              ("VPN logs", "Authentication logs")),
    Technique("T1078", "Valid Accounts", "defense-evasion",
              ("valid accounts", "stolen credentials", "compromised credentials", "legitimate credentials"),
              ("Authentication logs", "Identity provider sign-in logs")),
    Technique("T1059.001", "Command and Scripting Interpreter: PowerShell", "execution",
              ("powershell",),
              ("Process creation (Sysmon EID 1 / Windows 4688)", "PowerShell script block logs (4104)"),
              ("powershell", "-enc", "-EncodedCommand", "IEX", "DownloadString")),
    Technique("T1059.003", "Command and Scripting Interpreter: Windows Command Shell", "execution",
              ("cmd.exe", "command shell", "batch script"),
              ("Process creation (Sysmon EID 1 / Windows 4688)",),
              ("cmd.exe /c",)),
    Technique("T1047", "Windows Management Instrumentation", "execution",
              ("wmi", "wmic", "windows management instrumentation"),
              ("Process creation (Sysmon EID 1 / Windows 4688)", "WMI activity logs"),
              ("wmic", "process call create")),
    Technique("T1053.005", "Scheduled Task/Job: Scheduled Task", "persistence",
              ("scheduled task", "schtasks"),
              ("Process creation (Sysmon EID 1 / Windows 4688)", "Task Scheduler logs (4698)"),
              ("schtasks", "/create")),
    Technique("T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys", "persistence",
              ("run key", "registry run", "currentversion\\run"),
              ("Registry events (Sysmon EID 13)",),
              ("CurrentVersion\\Run",)),
    Technique("T1003.001", "OS Credential Dumping: LSASS Memory", "credential-access",
              ("lsass", "mimikatz", "credential dumping"),
              ("Process access (Sysmon EID 10)", "EDR telemetry"),
              ("lsass", "sekurlsa", "comsvcs.dll")),
    Technique("T1021.001", "Remote Services: Remote Desktop Protocol", "lateral-movement",
              ("rdp", "remote desktop"),
              ("Authentication logs (4624 logon type 10)", "Network flow logs")),
    Technique("T1021.002", "Remote Services: SMB/Windows Admin Shares", "lateral-movement",
              ("psexec", "admin shares", "smb"),
              ("Process creation (Sysmon EID 1 / Windows 4688)", "Network share access (5140)"),
              ("psexec", "\\\\ADMIN$")),
    Technique("T1018", "Remote System Discovery", "discovery",
              ("network scanning", "remote system discovery", "advanced ip scanner", "netscan"),
              ("Process creation (Sysmon EID 1 / Windows 4688)", "Network flow logs"),
              ("net view", "nltest")),
    Technique("T1087", "Account Discovery", "discovery",
              ("account discovery", "adfind", "net user", "net group"),
              ("Process creation (Sysmon EID 1 / Windows 4688)",),
              ("net user", "net group", "adfind")),
    Technique("T1105", "Ingress Tool Transfer", "command-and-control",
              ("ingress tool transfer", "downloaded additional", "certutil", "bitsadmin"),
              ("Process creation (Sysmon EID 1 / Windows 4688)", "Proxy / firewall logs"),
              ("certutil -urlcache", "bitsadmin /transfer")),
    Technique("T1071.001", "Application Layer Protocol: Web Protocols", "command-and-control",
              ("command and control", "c2", "beacon", "cobalt strike"),
              ("Proxy / firewall logs", "DNS logs")),
    Technique("T1219", "Remote Access Software", "command-and-control",
              ("anydesk", "teamviewer", "screenconnect", "remote access software", "remote monitoring and management"),
              ("Process creation (Sysmon EID 1 / Windows 4688)", "Network flow logs"),
              ("anydesk", "teamviewer", "screenconnect")),
    Technique("T1567.002", "Exfiltration to Cloud Storage", "exfiltration",
              ("rclone", "mega.nz", "exfiltration to cloud", "cloud storage"),
              ("Proxy / firewall logs", "Process creation (Sysmon EID 1 / Windows 4688)"),
              ("rclone",)),
    Technique("T1486", "Data Encrypted for Impact", "impact",
              ("ransomware", "encrypted files", "encryption of files", "data encrypted"),
              ("File events (Sysmon EID 11)", "EDR telemetry")),
    Technique("T1490", "Inhibit System Recovery", "impact",
              ("shadow copies", "vssadmin", "inhibit system recovery", "bcdedit"),
              ("Process creation (Sysmon EID 1 / Windows 4688)",),
              ("vssadmin delete shadows", "wbadmin delete", "bcdedit /set")),
    Technique("T1562.001", "Impair Defenses: Disable or Modify Tools", "defense-evasion",
              ("disable antivirus", "disabled security tools", "tamper", "disable defender", "impair defenses"),
              ("EDR telemetry", "Windows Defender operational logs"),
              ("Set-MpPreference", "DisableRealtimeMonitoring")),
)
