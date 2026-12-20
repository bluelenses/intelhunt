# Synthetic Advisory: "Glasswing" Ransomware Affiliate Activity

> **This advisory is entirely fictional.** It was written for IntelHunt demos and tests. All indicators use
> reserved documentation address ranges or invented domains and must not be treated as real threat intelligence.

## Summary

A fictional ransomware affiliate tracked as "Glasswing" gains initial access by exploiting a vulnerability in an
unpatched VPN appliance (CVE-2099-12345) and, in some cases, through spearphishing emails with a malicious attachment.

## Technical details

After access, the actors use valid accounts obtained through credential dumping of LSASS memory with Mimikatz.
They run encoded PowerShell commands (`powershell -enc ...`) and create a scheduled task with `schtasks /create`
for persistence.

For discovery the actors use AdFind and Advanced IP Scanner, then move laterally with PsExec and RDP.
Additional tools are downloaded with `certutil -urlcache` from hxxp://update-glasswing[.]xyz/payload.bin.

Command and control uses Cobalt Strike beacons to cdn-glasswing[.]top over HTTPS (198.51.100.23 and 203.0.113.77).
Before encryption, data is exfiltrated with Rclone to cloud storage. The actors delete shadow copies with
`vssadmin delete shadows /all /quiet` and attempt to disable Defender, then deploy ransomware.

## Indicators of compromise

| Type | Value |
|------|-------|
| SHA256 | 3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea |
| MD5 | 9e107d9d372bb6826bd81d3542a419d6 |
| Domain | cdn-glasswing[.]top |
| Domain | update-glasswing[.]xyz |
| IP | 198.51.100.23 |
| IP | 203.0.113.77 |

## References

- https://attack.mitre.org/techniques/T1486/
