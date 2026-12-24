# Blue Team Investigations

Write-ups of DFIR and SOC investigations: what I looked at, why, the commands I ran, what I found, and how it could be detected.

| Investigation | Category | Techniques | Tools | Source |
|---|---|---|---|---|
| [PsExec Lateral Movement over SMB](network-forensics/psexec-lateral-movement/) | Network forensics | T1021.002, T1570, T1569.002 | tshark, Wireshark | CyberDefenders: PsExec Hunt |
| [SQL Injection to Web Shell: Web Server Compromise](network-forensics/web-server-sqli-webshell/) | Network forensics | T1190, T1595.003, T1110.001, T1505.003, T1059.004 | tshark, Python, VirusTotal | CyberDefenders: Web Investigation |
| [Apache Tomcat Takeover: Default Credentials to Root Reverse Shell](network-forensics/tomcat-manager-takeover/) | Network forensics | T1046, T1595.003, T1078.001, T1059.004, T1053.003 | tshark, Python, VirusTotal | CyberDefenders: Tomcat Takeover |
| [DanaBot Infection: Obfuscated JavaScript Downloader to DLL and C2](network-forensics/danabot-js-downloader/) | Network forensics / malware traffic | T1204.002, T1059.007, T1027, T1105, T1218.011, T1070.004 | tshark, webcrack | CyberDefenders: DanaBot |
| [XLMRat: VBScript Downloader to AsyncRAT via a Fake JPG](network-forensics/xlmrat-asyncrat/) | Network forensics / malware traffic | T1059.005, T1059.001, T1036.008, T1620, T1053.005, T1218.009, T1571 | tshark, Python, whois, VirusTotal | CyberDefenders: XLMRat |
| [Lockdown: IIS Web Shell over SMB to AgentTesla](network-forensics/lockdown-iis-webshell-agenttesla/) | Network, memory and malware analysis | T1046, T1135, T1021.002, T1505.003, T1571, T1547.001, T1027.002, T1071.003 | tshark, Volatility 3, UPX, VirusTotal | CyberDefenders: Lockdown |

Analysis is done in disposable cloud environments; lab evidence files are not redistributed here.
