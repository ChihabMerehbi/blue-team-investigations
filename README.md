# Blue Team Investigations

Write-ups of DFIR and SOC investigations: what I looked at, why, the commands I ran, what I found, and how it could be detected.

| Investigation | Category | Techniques | Tools | Source |
|---|---|---|---|---|
| [PsExec Lateral Movement over SMB](network-forensics/psexec-lateral-movement/) | Network forensics | T1021.002, T1570, T1569.002 | tshark, Wireshark | CyberDefenders: PsExec Hunt |
| [SQL Injection to Web Shell: Web Server Compromise](network-forensics/web-server-sqli-webshell/) | Network forensics | T1190, T1595.003, T1110.001, T1505.003, T1059.004 | tshark, Python, VirusTotal | CyberDefenders: Web Investigation |
| [Apache Tomcat Takeover: Default Credentials to Root Reverse Shell](network-forensics/tomcat-manager-takeover/) | Network forensics | T1046, T1595.003, T1078.001, T1059.004, T1053.003 | tshark, Python, VirusTotal | CyberDefenders: Tomcat Takeover |

Analysis is done in disposable cloud environments; lab evidence files are not redistributed here.
